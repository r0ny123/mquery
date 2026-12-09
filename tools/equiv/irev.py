"""Exact evaluators for yx2ursa output. Both raise on anything they do not know; they never guess.
ev_ir(ir, data)     : the JSON IR (combined_ir / rules[].ir). `near` needs a Chunker: the subtree
                      must hold inside one unit of the file (a chunk, or a seam across a cut).
                      With a Chunker, literals are taken as the ursadb index takes them (`has`).
ev_text(query, data): the ursadb query text, parsed the way ursadb parses it: `&` and `|` have equal
                      precedence and group to the right; `{hex}` literal, `{}` = every file,
                      filesize bounds, `(min K of (a, b, ...))`, brackets.
"""

import re
from operator import ge, gt, le, lt

_SIZE_OPS = {"<": lt, "<=": le, ">": gt, ">=": ge}


_M = (1 << 64) - 1


def _mix(x):
    x ^= x >> 33
    x = (x * 0xFF51AFD7ED558CCD) & _M
    x ^= x >> 33
    x = (x * 0xC4CEB9FE1A85EC53) & _M
    return x ^ (x >> 33)


GEAR = [_mix((i * 0x1234567 + 7) & _M) for i in range(256)]


class Chunker:
    """Normalized gear-hash content-defined chunking (min avg/4, max avg*8)
    and a seam at every cut: the last w-1 bytes before it and the first w-1
    after. Any stretch of at most w bytes then lies in one chunk or seam."""

    def __init__(self, w=256, avg=4096):
        self.w, self.avg, self.mn, self.mx = w, avg, avg // 4, avg * 8
        if w < 1 or self.mn < w - 1:
            raise ValueError("chunks must be at least w-1 bytes long")
        bits = (avg - 1).bit_length()
        self.mask_s = ((1 << (bits + 1)) - 1) << (64 - bits - 1)
        self.mask_l = ((1 << (bits - 1)) - 1) << (64 - bits + 1)
        self._last = (None, None)

    def cuts(self, data):
        out, s, n = [], 0, len(data)
        while s < n:
            e = n
            if n - s > self.mn:
                h, lim, norm = 0, s + min(n - s, self.mx), s + self.avg
                e = lim
                for i in range(s + self.mn, lim):
                    h = ((h << 1) + GEAR[data[i]]) & _M
                    if not h & (self.mask_s if i < norm else self.mask_l):
                        e = i + 1
                        break
            if e < n:
                out.append(e)
            s = e
        return out

    def units(self, data):
        if self._last[0] is not data:
            b = [0, *self.cuts(data), len(data)]
            chunks = [data[x:y] for x, y in zip(b, b[1:], strict=False)]
            k = self.w - 1
            seams = [
                a[len(a) - k :] + c[:k]
                for a, c in zip(chunks, chunks[1:], strict=False)
            ]
            self._last = (data, chunks + seams)
        return self._last[1]


def _wide4(w):
    return all(w[i + 1] == 0 and 0x20 <= w[i] <= 0x7E for i in range(0, 8, 2))


def has(lit, data, grams=True):
    """Whether an index would take `data` to hold `lit`. With `grams`, as ursadb
    does: a 3-byte literal is its g3 gram, a longer one every g4 gram of it
    and every 8-byte window that is 4 printable UTF-16LE characters (w4)."""
    if not grams or len(lit) == 3:
        return lit in data
    n = len(lit)
    return all(lit[i : i + 4] in data for i in range(n - 3)) and all(
        lit[i : i + 8] in data for i in range(n - 7) if _wide4(lit[i : i + 8])
    )


def _local(q, unit, data):
    """A `near` subtree on one unit of data: literals, and, or, nothing else.
    3-byte literals are asked of the whole file, whose g3 grams ursadb lists."""
    if not isinstance(q, dict) or len(q) != 1:
        raise ValueError(f"unknown IR node in near {q!r}")
    if "lit" in q:
        b = _lit(q)
        return has(b, data if len(b) == 3 else unit)
    if q.get("and"):
        return all([_local(x, unit, data) for x in q["and"]])
    if q.get("or"):
        return any([_local(x, unit, data) for x in q["or"]])
    raise ValueError(f"unknown IR node in near {q!r}")


def _lit(q):
    b = bytes.fromhex(q["lit"])
    if len(b) < 3:
        raise ValueError("literal shorter than 3 bytes")
    return b


def ev_ir(q, data: bytes, units: "Chunker | None" = None) -> bool:
    if q == "all":
        return True
    if not isinstance(q, dict) or len(q) not in (1, 2):
        raise ValueError(f"unknown IR node {q!r}")
    if "lit" in q:
        return has(_lit(q), data, units is not None)
    if "near" in q and "span" in q:
        if units is None:
            raise ValueError("near without a unit model")
        span = q["span"]
        if not isinstance(span, int) or span < 1:
            raise ValueError("bad span")
        # An index whose seams are too short for the span answers per file.
        if span > units.w:
            return _local(q["near"], data, data)
        return any(_local(q["near"], u, data) for u in units.units(data))
    if "filesize_lt" in q:
        return len(data) < q["filesize_lt"]
    if "filesize_le" in q:
        return len(data) <= q["filesize_le"]
    if "size" in q:
        return any(lo <= len(data) <= hi for lo, hi in q["size"])
    if "and" in q:
        if not q["and"]:
            raise ValueError("empty and")
        return all([ev_ir(x, data, units) for x in q["and"]])
    if "or" in q:
        if not q["or"]:
            raise ValueError("empty or")
        return any([ev_ir(x, data, units) for x in q["or"]])
    if "min" in q and "of" in q:
        if not q["of"] or q["min"] < 1:
            raise ValueError("bad min")
        return sum(ev_ir(x, data, units) for x in q["of"]) >= q["min"]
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


def ev_text(query: str, data: bytes, grams=False) -> bool:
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
            return has(b, data, grams)
        raise ValueError(f"unexpected token {x!r}")

    v = expr()
    if i != len(t):
        raise ValueError(f"trailing tokens {t[i : i + 4]}")
    return v
