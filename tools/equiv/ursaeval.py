"""Evaluator for ursadb SELECT queries as produced by mquery's yaraparse.

Semantics (exact substring search on the sample bytes):
  * "..." literal (escapes \\xHH \\\\ \\" \\n \\r \\t) and w"..." (wide: each byte followed by 00)
  * {hex}: bytes, ?? wildcard, ?X / X? nibble wildcards, (aa bb|cc) alternatives, nesting allowed
  * a literal/hex whose shortest possible expansion is < 3 bytes is True (ursadb cannot index it)
  * a & b, a | b: ursadb has NO precedence and is right-associative: a & b | c == a & (b | c)
  * (min N of (a, b, ...)) : at least N of the sub-expressions true
  * ( expr )
  * empty / None / whitespace-only query: everything, True
Anything else raises UrsaSyntaxError. Never guesses.
"""

import re
from functools import lru_cache
from typing import Optional

MIN_INDEXABLE = 3


class UrsaSyntaxError(Exception):
    pass


# ---- hex atoms -----------------------------------------------------------
_HEXDIG = "0123456789abcdefABCDEF"


def _parse_hex_seq(s: str, i: int, depth: int):
    """Parse a sequence up to '|' / ')' / end. Returns (regex_bytes, min_len, i)."""
    out = []
    minlen = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c in "|)":
            break
        if c == "(":
            alts = []
            alt_min = []
            i += 1
            while True:
                rx, ml, i = _parse_hex_seq(s, i, depth + 1)
                alts.append(rx)
                alt_min.append(ml)
                if i >= n:
                    raise UrsaSyntaxError("unterminated ( in hex string")
                if s[i] == "|":
                    i += 1
                    continue
                if s[i] == ")":
                    i += 1
                    break
            out.append(b"(?:" + b"|".join(alts) + b")")
            minlen += min(alt_min)
            continue
        two = s[i : i + 2]
        if len(two) < 2:
            raise UrsaSyntaxError(f"dangling hex digit {c!r}")
        if two == "??":
            out.append(b".")
        elif two[0] in _HEXDIG and two[1] in _HEXDIG:
            out.append(re.escape(bytes([int(two, 16)])))
        elif two[0] in _HEXDIG and two[1] == "?":
            hi = int(two[0], 16)
            out.append(
                b"["
                + b"".join(re.escape(bytes([hi * 16 + k])) for k in range(16))
                + b"]"
            )
        elif two[0] == "?" and two[1] in _HEXDIG:
            lo = int(two[1], 16)
            out.append(
                b"["
                + b"".join(re.escape(bytes([k * 16 + lo])) for k in range(16))
                + b"]"
            )
        else:
            raise UrsaSyntaxError(f"unsupported hex token {two!r}")
        minlen += 1
        i += 2
    return b"".join(out), minlen, i


@lru_cache(maxsize=4096)
def compile_hex(body: str):
    rx, minlen, i = _parse_hex_seq(body, 0, 0)
    if i != len(body):
        raise UrsaSyntaxError(
            f"unbalanced ) or | in hex string at {i}: {body[:60]!r}"
        )
    return re.compile(rx, re.DOTALL), minlen


# ---- tokenizer / parser --------------------------------------------------
class _P:
    def __init__(self, q: str, data: bytes):
        self.q = q
        self.i = 0
        self.data = data

    def ws(self):
        while self.i < len(self.q) and self.q[self.i].isspace():
            self.i += 1

    def peek(self) -> str:
        self.ws()
        return self.q[self.i] if self.i < len(self.q) else ""

    def eat(self, c: str):
        self.ws()
        if not self.q.startswith(c, self.i):
            raise UrsaSyntaxError(
                f"expected {c!r} at {self.i}: {self.q[self.i : self.i + 30]!r}"
            )
        self.i += len(c)

    def expr(self) -> bool:
        lhs = self.term()
        c = self.peek()
        if c in ("&", "|"):
            self.i += 1
            rhs = self.expr()  # right associative, no precedence
            return (lhs and rhs) if c == "&" else (lhs or rhs)
        return lhs

    def term(self) -> bool:
        c = self.peek()
        if c == "(":
            self.i += 1
            v = self.expr()
            self.eat(")")
            return v
        if c == "{":
            end = self.q.find("}", self.i)
            if end < 0:
                raise UrsaSyntaxError("unterminated {")
            body = self.q[self.i + 1 : end]
            self.i = end + 1
            rx, minlen = compile_hex(body)
            if minlen < MIN_INDEXABLE:
                return True
            return rx.search(self.data) is not None
        if c == '"' or (c == "w" and self.q.startswith('w"', self.i)):
            wide = c == "w"
            if wide:
                self.i += 1
            self.i += 1
            buf = bytearray()
            q = self.q
            while True:
                if self.i >= len(q):
                    raise UrsaSyntaxError("unterminated string")
                ch = q[self.i]
                if ch == '"':
                    self.i += 1
                    break
                if ch == "\\":
                    nx = q[self.i + 1 : self.i + 2]
                    if nx == "x" and re.fullmatch(
                        r"[0-9a-fA-F]{2}", q[self.i + 2 : self.i + 4]
                    ):
                        buf.append(int(q[self.i + 2 : self.i + 4], 16))
                        self.i += 4
                        continue
                    esc = {"\\": 0x5C, '"': 0x22, "n": 10, "r": 13, "t": 9}
                    if nx in esc:
                        buf.append(esc[nx])
                        self.i += 2
                        continue
                    raise UrsaSyntaxError(f"unsupported escape \\{nx}")
                if ord(ch) > 0x7F:
                    raise UrsaSyntaxError(
                        "non-ASCII character in string literal"
                    )
                buf.append(ord(ch))
                self.i += 1
            raw = bytes(buf)
            if wide:
                raw = bytes(x for b in raw for x in (b, 0))
                width = len(raw) // 2  # ursadb indexes by logical char count
                if width < MIN_INDEXABLE:
                    return True
            elif len(raw) < MIN_INDEXABLE:
                return True
            return raw in self.data
        if self.q.startswith("min", self.i):
            self.i += 3
            self.ws()
            m = re.compile(r"\d+").match(self.q, self.i)
            if not m:
                raise UrsaSyntaxError("min needs a number")
            n = int(m.group())
            self.i = m.end()
            self.ws()
            if not self.q.startswith("of", self.i):
                raise UrsaSyntaxError("min N needs 'of'")
            self.i += 2
            self.eat("(")
            vals = [self.expr()]
            while self.peek() == ",":
                self.i += 1
                vals.append(self.expr())
            self.eat(")")
            return sum(vals) >= n
        raise UrsaSyntaxError(
            f"unexpected {self.q[self.i : self.i + 30]!r} at {self.i}"
        )


def evaluate(query: Optional[str], data: bytes) -> bool:
    """True when ursadb would select a file with these bytes."""
    if query is None or not query.strip():
        return True
    p = _P(query, data)
    v = p.expr()
    p.ws()
    if p.i != len(p.q):
        raise UrsaSyntaxError(
            f"trailing input at {p.i}: {p.q[p.i : p.i + 30]!r}"
        )
    return v
