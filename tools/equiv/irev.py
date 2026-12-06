"""Exact evaluators for yx2ursa output. Both raise on anything they do not know; they never guess.
ev_ir(ir, data)     : the JSON IR (combined_ir / rules[].ir)
ev_text(query, data): the ursadb query text, parsed the way ursadb parses it: `&` and `|` have equal
                      precedence and group to the right; `{hex}` literal, `{}` = every file,
                      filesize bounds, `(min K of (a, b, ...))`, brackets.
"""

import re
from operator import ge, gt, le, lt

_SIZE_OPS = {"<": lt, "<=": le, ">": gt, ">=": ge}


def ev_ir(q, data: bytes) -> bool:
    if q == "all":
        return True
    if not isinstance(q, dict) or len(q) not in (1, 2):
        raise ValueError(f"unknown IR node {q!r}")
    if "lit" in q:
        b = bytes.fromhex(q["lit"])
        if len(b) < 3:
            raise ValueError("literal shorter than 3 bytes")
        return b in data
    if "filesize_lt" in q:
        return len(data) < q["filesize_lt"]
    if "filesize_le" in q:
        return len(data) <= q["filesize_le"]
    if "size" in q:
        return any(lo <= len(data) <= hi for lo, hi in q["size"])
    if "and" in q:
        if not q["and"]:
            raise ValueError("empty and")
        return all([ev_ir(x, data) for x in q["and"]])
    if "or" in q:
        if not q["or"]:
            raise ValueError("empty or")
        return any([ev_ir(x, data) for x in q["or"]])
    if "min" in q and "of" in q:
        if not q["of"] or q["min"] < 1:
            raise ValueError("bad min")
        return sum(ev_ir(x, data) for x in q["of"]) >= q["min"]
    raise ValueError(f"unknown IR node {q!r}")


_TOK = re.compile(r"\s*(\{[0-9a-f]*\}|filesize|[<>]=?|min|of|\d+|[()&|,])")


def _tokens(s):
    pos = 0
    out = []
    s = s.rstrip()
    while pos < len(s):
        m = _TOK.match(s, pos)
        if not m:
            raise ValueError(f"bad query text at {pos}: {s[pos : pos + 30]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def ev_text(query: str, data: bytes) -> bool:
    t = _tokens(query)
    i = 0

    def peek():
        return t[i] if i < len(t) else None

    def take(x=None):
        nonlocal i
        if i >= len(t) or (x is not None and t[i] != x):
            raise ValueError(f"expected {x!r} at token {i}: {t[i : i + 4]}")
        i += 1
        return t[i - 1]

    def expr():  # operand (op operand)*, equal precedence, grouped to the right
        vals = [operand()]
        ops = []
        while peek() in ("&", "|"):
            ops.append(take())
            vals.append(operand())
        v = vals.pop()
        while ops:
            a = vals.pop()
            v = (a and v) if ops.pop() == "&" else (a or v)
        return v

    def operand():
        x = take()
        if x == "(":
            if peek() == "min":
                take()
                k = int(take())
                take("of")
                take("(")
                vals = [expr()]
                while peek() == ",":
                    take()
                    vals.append(expr())
                take(")")
                take(")")
                if k < 1:
                    raise ValueError("min 0")
                return sum(vals) >= k
            v = expr()
            take(")")
            return v
        if x == "filesize":
            op = take()
            if op not in _SIZE_OPS:
                raise ValueError("bad filesize operator")
            n = int(take())
            if not 0 <= n < 2**64:
                raise ValueError("filesize constant out of range")
            return _SIZE_OPS[op](len(data), n)
        if x.startswith("{"):
            if x == "{}":
                return True
            b = bytes.fromhex(x[1:-1])
            if len(b) < 3:
                raise ValueError("literal shorter than 3 bytes")
            return b in data
        raise ValueError(f"unexpected token {x!r}")

    v = expr()
    if i != len(t):
        raise ValueError(f"trailing tokens {t[i : i + 4]}")
    return v
