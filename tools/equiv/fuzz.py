# ruff: noqa: E731, E741
"""Property test cases for the translator, grown from the yx2ursa prototype.

Random rule sources (1-3 rules, 1-5 patterns each) and, per source, 8 files
built from instances of a random subset of the patterns. YARA-X decides the
truth later. Covers text modifiers (xor ranges, base64 with custom alphabets,
nocase, wide), hex with jumps, masks and alternatives, regexes with inline
flags, filesize bounds on both sides of the file size, and chains of up to 3
rules with global and private ones.
"""

import base64
import random

import yara_x

R = random.Random(0)


def compile_yx(src):
    c = yara_x.Compiler()
    c.enable_includes(False)
    c.add_source(src)
    return c.build()


ALNUM = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
STD = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def rb(n):
    return bytes(R.randrange(256) for _ in range(n))


def wide(b):
    return bytes(x for c in b for x in (c, 0))


def esc_text(b):
    return "".join(
        chr(c) if 0x20 <= c < 0x7F and c not in b'"\\' else "\\x%02x" % c
        for c in b
    )


def flip(b):
    return bytes(
        c ^ 0x20 if c < 128 and chr(c).isalpha() and R.random() < 0.5 else c
        for c in b
    )


def gen_text():
    n = R.randint(3, 9)
    raw = bytes(
        R.choice(ALNUM)
        if R.random() < 0.85
        else R.choice(b" .-_/\\\x00\x01\xff\xe9\x80")
        for _ in range(n)
    )
    mods = []
    a = R.random()
    asc, wid = (
        (True, False)
        if a < 0.5
        else (False, True)
        if a < 0.7
        else (True, True)
    )
    if wid:
        mods.append("wide")
    if asc and (wid or R.random() < 0.2):
        mods.append("ascii")
    kind = R.choice(
        ["plain", "plain", "nocase", "xor", "xorr", "b64", "b64w", "b64both"]
    )
    lo, hi = 0, 255
    alpha = STD
    if kind.startswith("b64") and R.random() < 0.35:
        l = list(STD)
        R.shuffle(l)
        alpha = bytes(l)
    arg = "" if alpha == STD else '("%s")' % alpha.decode()
    if kind == "nocase":
        mods.append("nocase")
    elif kind == "xor":
        mods.append("xor")
    elif kind == "xorr":
        lo = R.randrange(250)
        hi = R.randint(lo, min(255, lo + 6))
        mods.append(
            f"xor(0x{lo:02x}-0x{hi:02x})"
            if R.random() < 0.5
            else f"xor({lo}-{hi})"
        )
    elif kind == "b64":
        mods.append("base64" + arg)
    elif kind == "b64w":
        mods.append("base64wide" + arg)
    elif kind == "b64both":
        mods += ["base64" + arg, "base64wide" + arg]
    if not kind.startswith("b64") and R.random() < 0.2:
        mods.append("fullword")
    if R.random() < 0.1:
        mods.append("private")

    def sample():
        b = raw
        if kind == "nocase":
            b = flip(b)
        use_wide = wid and (not asc or R.random() < 0.5)
        if use_wide:
            b = wide(b)
        if kind in ("xor", "xorr"):
            k = R.randint(lo, hi)
            b = bytes(c ^ k for c in b)
        if kind.startswith("b64"):
            enc = base64.b64encode(
                rb(R.randint(0, 4)) + b + rb(R.randint(0, 4))
            ).translate(bytes.maketrans(STD, alpha))
            w = kind == "b64w" or (kind == "b64both" and R.random() < 0.5)
            return wide(enc) if w else enc
        return b" " + b + b" "

    return f'"{esc_text(raw)}" ' + " ".join(mods), sample


def gen_hex(depth=0):
    toks = []
    samp = []

    def byte():
        v = R.randrange(256)
        toks.append("%02X" % v)
        samp.append(lambda v=v: bytes([v]))

    for _ in range(R.randint(1, 3)):
        byte()
    for _ in range(R.randint(1, 8)):
        k = R.random()
        if k < 0.45:
            byte()
        elif k < 0.52:
            toks.append("??")
            samp.append(lambda: rb(1))
        elif k < 0.60:
            h = R.randrange(16)
            toks.append("%X?" % h)
            samp.append(lambda h=h: bytes([h << 4 | R.randrange(16)]))
        elif k < 0.68:
            l = R.randrange(16)
            toks.append("?%X" % l)
            samp.append(lambda l=l: bytes([R.randrange(16) << 4 | l]))
        elif k < 0.74:
            v = R.randrange(256)
            toks.append("~%02X" % v)
            samp.append(
                lambda v=v: bytes(
                    [R.choice([x for x in range(256) if x != v])]
                )
            )
        elif k < 0.78:
            h = R.randrange(16)
            form = R.random() < 0.5
            toks.append("~%X?" % h if form else "~?%X" % h)
            samp.append(
                lambda h=h, form=form: bytes(
                    [
                        R.choice(
                            [
                                x
                                for x in range(256)
                                if ((x >> 4) if form else (x & 15)) != h
                            ]
                        )
                    ]
                )
            )
        elif k < 0.88 and depth == 0:
            a = R.randint(0, 4)
            b = a + R.randint(0, 4)
            form = R.random()
            toks.append(
                f"[{a}]"
                if form < 0.3
                else f"[{a}-{b}]"
                if form < 0.8
                else f"[{a}-]"
            )
            samp.append(
                lambda a=a, b=b, form=form: rb(
                    a if form < 0.3 else R.randint(a, b)
                )
            )
            byte()
        elif depth < 2:
            alts = [gen_hex(depth + 1) for _ in range(R.randint(2, 3))]
            toks.append("( " + " | ".join(a[0] for a in alts) + " )")
            samp.append(lambda alts=alts: R.choice(alts)[1]())
            byte()
        else:
            byte()
    for _ in range(R.randint(1, 2)):
        byte()
    src = " ".join(toks)
    f = lambda: b"".join(s() for s in samp)
    return (src, f) if depth else ("{ " + src + " }", f)


def re_lit(c):
    ch = chr(c)
    if ch.isalnum() or ch in " _-":
        return ch
    if ch in "<>":
        return "\\" + ch
    return "\\x%02x" % c


def gen_re(depth=0):
    parts = []
    samp = []
    for _ in range(R.randint(2, 5) if depth == 0 else R.randint(1, 3)):
        k = R.random()
        if k < 0.5:
            lit = bytes(
                R.choice(ALNUM + b" .\x00\xfe<>")
                for _ in range(R.randint(1, 5))
            )
            s = "".join(re_lit(c) for c in lit)
            f = lambda lit=lit: lit
        elif k < 0.6:
            s = "."
            f = lambda: bytes([R.choice([x for x in range(256) if x != 10])])
        elif k < 0.7:
            s, pool = R.choice(
                [
                    ("\\d", b"0123456789"),
                    ("\\w", ALNUM + b"_"),
                    ("\\s", b" \t"),
                    ("[a-f0-9]", b"abcdef0123456789"),
                    ("[^a]", b"bcdXYZ\x00"),
                    ("[xX]", b"xX"),
                    ("[0-3]", b"0123"),
                ]
            )
            f = lambda pool=pool: bytes([R.choice(pool)])
        elif depth < 2:
            alts = [gen_re(depth + 1) for _ in range(R.randint(1, 3))]
            # inline flag groups: the sample flips case at random, the engine decides what matches
            op = R.choice(
                [
                    "(",
                    "(?:",
                    "(",
                    "(?:",
                    "(?i:",
                    "(?-i:",
                    "(?s:",
                    "(?is:",
                    "(?i-s:",
                ]
            )
            s = op + "|".join(a[0] for a in alts) + ")"
            f = (
                (lambda alts=alts: flip(R.choice(alts)[1]()))
                if "i" in op
                else (lambda alts=alts: R.choice(alts)[1]())
            )
        else:
            s = "q"
            f = lambda: b"q"
        q = R.random()
        if q < 0.08:
            s += "?"
            g = lambda f=f: f() if R.random() < 0.5 else b""
        elif q < 0.14:
            s += "+"
            g = lambda f=f: b"".join(f() for _ in range(R.randint(1, 3)))
        elif q < 0.19 and parts:
            s += "*"
            g = lambda f=f: b"".join(f() for _ in range(R.randint(0, 3)))
        elif q < 0.27:
            a = R.randint(0, 3)
            b = a + R.randint(0, 2)
            s += (
                R.choice(["{%d,%d}" % (a, b), "{%d}" % b])
                if (a or parts)
                else "{%d}" % (b or 1)
            )
            lo_, hi_ = (
                (a, b)
                if "," in s[-6:]
                else ((b or 1), (b or 1))
                if not (a or parts)
                else (b, b)
            )
            g = lambda f=f, lo_=lo_, hi_=hi_: b"".join(
                f() for _ in range(R.randint(lo_, hi_))
            )
        else:
            g = f
        parts.append(s)
        samp.append(g)
    return "".join(parts), (lambda: b"".join(g() for g in samp))


def gen_regex():
    s, f = gen_re()
    flags = R.choice(["", "", "i", "s", "is"])
    mods = []
    k = R.random()
    pure = None
    if (
        k < 0.12
    ):  # the YARA-X 1.25.0 literal path: a pure literal under an inline flag
        pure = bytes(R.choice(ALNUM) for _ in range(R.randint(3, 7)))
        body = (
            pure.decode()
            if R.random() < 0.7
            else pure[:3].decode() + "|" + pure[3:].decode() + "zz"
        )
        s = (
            R.choice(
                [
                    "(?-i:%s)",
                    "(?-i)%s",
                    "(?i:%s)",
                    "(?i)%s",
                    "(?s:%s)",
                    "x(?-i:%s)y",
                    "(?-i:%s)tail",
                ]
            )
            % body
        )
        f = lambda: pure
    elif k < 0.18:
        s = R.choice(["(?i)", "(?-i)", "(?s)", "(?U)"]) + s
    a = R.random()
    asc, wid = (
        (True, False)
        if a < 0.6
        else (False, True)
        if a < 0.8
        else (True, True)
    )
    if wid:
        mods.append("wide")
    if asc and wid:
        mods.append("ascii")
    nc = "i" in flags
    if R.random() < 0.15:
        mods.append("nocase")
        nc = True

    def sample():
        b = f()
        if s.startswith("x(?"):
            b = b"x" + b + b"y"
        if s.endswith("tail"):
            b = b + b"tail"
        if nc or "(?" in s:
            b = flip(b) if R.random() < 0.7 else b
        if wid and (not asc or R.random() < 0.5):
            b = wide(b)
        return b

    return f"/{s}/{flags} " + " ".join(mods), sample


def gen_cond(ids, depth=0):
    k = R.random()
    a = R.choice(ids)
    n = a[1:]
    if depth < 3 and k < 0.22:
        return f"({gen_cond(ids, depth + 1)} and {gen_cond(ids, depth + 1)})"
    if depth < 3 and k < 0.40:
        return f"({gen_cond(ids, depth + 1)} or {gen_cond(ids, depth + 1)})"
    if k < 0.44:
        return f"not {gen_cond(ids, depth + 1)}"
    sub = R.sample(ids, R.randint(1, len(ids)))
    st = "(" + ", ".join(sub) + ")"
    fs = R.choice([0, 1, 10, 20, 30, 40, 60, 100, 1000])
    opts = [
        a,
        a,
        a,
        f"#{n} > {R.randint(-1, 2)}",
        f"#{n} > #{R.choice(ids)[1:]}",
        f"#{n} >= #{R.choice(ids)[1:]} + {R.randint(0, 1)}",
        f"#{R.choice(ids)[1:]} - 1 < #{n}",
        f"#{n} > #{R.choice(ids)[1:]} - 1",
        f"#{n} >= {R.randint(0, 2)}",
        f"#{n} == {R.randint(0, 2)}",
        f"#{n} < {R.randint(0, 3)}",
        f"{R.randint(0, 2)} < #{n}",
        f"{R.randint(0, 2)} <= #{n}",
        f"@{n} >= 0",
        f"@{n}[1] < 100000",
        f"!{n} != 0",
        f"!{n}[1] > 2",
        f"{a} at {R.randint(0, 3)}",
        f"{a} in (0..filesize)",
        f"{R.randint(0, len(sub))} of {st}",
        f"any of {st}",
        f"all of {st}",
        "any of them",
        "all of them",
        f"{R.randint(1, 3)} of them",
        "none of them",
        f"{R.choice([0, 1, 30, 50, 51, 100])}% of {st}",
        f"for any of {st} : ( $ )",
        f"for all of {st} : ( # >= 1 )",
        f"for {R.randint(1, 2)} of them : ( @ >= 0 )",
        "for any of them : ( # == 0 )",
        f"for any i in (1..#{n}) : ( @{n}[i] >= 0 )",
        f"for all i in (1..#{n}) : ( @{n}[i] >= 0 )",
        f"for any i in (0..2) : ( i == 1 or {a} )",
        f"uint8(@{n}) >= 0",
        f"@{n} + 1 > 0",
        f"not {a}",
        f"#{n} == 0",
        "filesize > 0",
        f"{R.randint(1, 2)} of ({a}, filesize > 0, #{n} > 1)",
        f"any of {st} at 0",
        f"with v = #{n} : ( v > 0 )",
        f"defined @{n}",
        f"not defined @{n}",
        f"@{n} == @{R.choice(ids)[1:]}",
        f"#{n} in (0..100) > 0",
        "true",
        "false",
        f"filesize < {fs}",
        f"filesize <= {fs}",
        f"filesize >= {fs}",
        f"filesize == {fs}",
        f"{fs} > filesize",
        f"filesize < {fs} + #{n}",
        f"filesize < @{n}",
        f"!{n} < filesize",
        f"@{n} + 1",
        f"(#{n} + #{R.choice(ids)[1:]})",
        f"!{n} - 3",
        f"(#{n} & 1)",
        f"-@{n}",
        f"(@{n} << 1)",
        f"(!{n} * #{R.choice(ids)[1:]})",
        f"~#{n}",
        f"(@{n} % 2)",
        f"any of ({a}, filesize < {fs})",
        f"for any i in (0..1) : ( filesize <= {fs} and {a} )",
    ]
    return R.choice(opts)


def gen_rule(name, flags="", extra=""):
    pats = []
    for i in range(R.randint(1, 5)):
        src, f = R.choice([gen_text, gen_text, gen_hex, gen_regex])()
        pats.append((f"$s{i}" if R.random() < 0.7 else f"$t{i}", src, f))
    ids = [p[0] for p in pats]
    cond = gen_cond(ids)
    body = "\n".join(f"    {i} = {s}" for i, s, _ in pats)
    k = R.random()
    fs = R.choice([0, 1, 8, 16, 24, 32, 48, 64, 100, 4096])
    size = ""
    if k < 0.30:
        size = f" and filesize {R.choice(['<', '<='])} {fs}"
    elif k < 0.34:
        size = f" and filesize < {R.choice([1, 2])}KB"
    elif k < 0.37:
        size = f" and (filesize < {fs} and filesize <= {fs + R.randint(-3, 3) if fs > 3 else fs})"
    return (
        f"{flags}rule {name} {{\n  strings:\n{body}\n  condition:\n    ({cond}){extra}{size} and (true or any of them)\n}}\n",
        pats,
    )


REF = [
    "",
    " and {p}",
    " or {p}",
    " and (1 of ({p}, filesize < 20))",
    " and not {p}",
]


def gen_source():
    k = R.random()
    if k < 0.7:
        return gen_rule("r0")
    a, pa = gen_rule(
        "g0", R.choice(["global ", "private ", "global private ", ""])
    )
    b, pb = gen_rule("r1", extra=R.choice(REF).format(p="g0"))
    src, pats = a + b, pa + pb
    if k > 0.9:
        c, pc = gen_rule(
            "r2",
            R.choice(["", "", "private ", "global "]),
            extra=R.choice(REF).format(p=R.choice(["g0", "r1"])),
        )
        src, pats = src + c, pats + pc
    return src, pats


def generate(n, seed):
    """Yields n (source, compiled rules, [sample bytes]) for sources YARA-X accepts."""
    global R
    R = random.Random(seed)
    made = 0
    while made < n:
        src, pats = gen_source()
        try:
            rules = compile_yx(src)
        except Exception:
            continue
        files = []
        for _ in range(6):
            chunks = [rb(R.randint(0, 6))]
            for _i, _s, f in pats:
                for _ in range(R.choice([0, 0, 1, 1, 1, 2, 3])):
                    try:
                        chunks.append(f())
                    except Exception:
                        pass
                    chunks.append(R.choice([b"", b" ", rb(R.randint(1, 5))]))
            R.shuffle(chunks)
            files.append(b"".join(chunks))
        files.append(b"")
        files.append(rb(40))
        made += 1
        yield src, rules, files
