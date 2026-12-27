"""Crafted (rule, sample) cases, grown from the yaraparse equivalence probe.

Ground truth is not decided here: YARA-X judges every pair later. This only
tries to produce samples that probably match, so the false-negative check has
something to chew on, plus near misses. ``nfuzz`` adds that many random hex,
regex and condition cases per fuzzer.
"""

import base64
import hashlib
import itertools
import random
import re._constants as sre_c
import re._parser as sre_parse

import signed_pe
import yara_x
from irev import _M, GEAR, Chunker


def _compile(src):
    c = yara_x.Compiler()
    c.enable_includes(False)
    c.add_source(src)
    return c.build()


def generate(seed=20261205, nfuzz=0, windows=(256,), avg=4096):
    """Returns a list of dicts {id, group, rule, sample} (sample is bytes), without duplicates.
    The near cases are planted across cuts of chunks of about `avg` bytes,
    for each segment window in `windows`."""
    SEED = seed
    rnd = random.Random(SEED)
    cases = []  # (id, group, rule, bytes)

    def add(cid, grp, rule, data):
        cases.append((cid, grp, rule, bytes(data)))

    PAD = [b"", b"\x00\x01\x02", b"hello world ", b"MZ\x90\x00"]

    def padded(x):
        return [rnd.choice(PAD) + x + rnd.choice(PAD)]

    def wide(b):
        return bytes(y for x in b for y in (x, 0))

    def swapcase_ascii(b):
        return bytes(
            (c ^ 0x20) if (65 <= c <= 90 or 97 <= c <= 122) else c for c in b
        )

    def lower_ascii(b):
        return bytes(c | 0x20 if 65 <= c <= 90 else c for c in b)

    def upper_ascii(b):
        return bytes(c & ~0x20 if 97 <= c <= 122 else c for c in b)

    def mixed(b):
        return bytes(
            (c ^ 0x20) if (i % 2 and (65 <= c <= 90 or 97 <= c <= 122)) else c
            for i, c in enumerate(b)
        )

    def b64(raw, alpha=None):
        out = []
        for k in range(3):
            e = base64.b64encode(b"\x07" * k + raw + b"\x09\x0a\x0b")
            if alpha:
                std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                e = e.decode().translate(str.maketrans(std, alpha)).encode()
            out.append(e)
        return out

    # ---------------------------------------------------------------- string specs
    # spec = (name, decl_without_identifier, [sample variants that probably match])
    SPECS = []

    def spec(name, decl, variants):
        SPECS.append((name, decl, [bytes(v) for v in variants]))

    TEXTS = {
        "ascii": b"abcdef",
        "mixed": b"AbCdEf",
        "short2": b"ab",
        "short3": b"abc",
        "high": "zażółć".encode(),
        "latin": b"caf\xe9",
        "esc": b"ab\xc0cd",
        "path": b"C:\\Windows\\x",
        "quote": b'say "hi" now',
        "nl": b"line1\nline2",
        "hexish": b"\\x41BCD",
        "zero": b"ab\x00cdef",
    }

    def lit(b):
        out = ""
        for c in b:
            ch = chr(c)
            if ch == '"':
                out += '\\"'
            elif ch == "\\":
                out += "\\\\"
            elif ch == "\n":
                out += "\\n"
            elif 32 <= c < 127:
                out += ch
            else:
                out += f"\\x{c:02x}"
        return f'"{out}"'

    for tn, t in TEXTS.items():
        L = lit(t)
        spec(f"plain_{tn}", L, [t])
        spec(f"ascii_{tn}", f"{L} ascii", [t])
        spec(f"wide_{tn}", f"{L} wide", [wide(t)])
        spec(f"aw_{tn}", f"{L} ascii wide", [t, wide(t)])
        spec(
            f"nocase_{tn}",
            f"{L} nocase",
            [t, swapcase_ascii(t), upper_ascii(t), lower_ascii(t), mixed(t)],
        )
        spec(
            f"widenocase_{tn}",
            f"{L} wide nocase",
            [wide(swapcase_ascii(t)), wide(t), wide(mixed(t))],
        )
        spec(
            f"awnocase_{tn}",
            f"{L} ascii wide nocase",
            [swapcase_ascii(t), wide(upper_ascii(t))],
        )
        spec(f"fullword_{tn}", f"{L} fullword", [b" " + t + b" ", t])
        spec(f"private_{tn}", f"{L} private", [t])
        # xor
        spec(
            f"xor_{tn}",
            f"{L} xor",
            [bytes(c ^ k for c in t) for k in (0, 1, 0x42, 0xFF)],
        )
        spec(f"xor0_{tn}", f"{L} xor(0)", [t])
        spec(f"xor1_{tn}", f"{L} xor(1)", [bytes(c ^ 1 for c in t)])
        spec(
            f"xorr_{tn}",
            f"{L} xor(1-3)",
            [bytes(c ^ k for c in t) for k in (1, 2, 3)],
        )
        spec(
            f"xorhex_{tn}",
            f"{L} xor(0x10-0x20)",
            [bytes(c ^ k for c in t) for k in (0x10, 0x18, 0x20)],
        )
        spec(
            f"xorhi_{tn}",
            f"{L} xor(3-255)",
            [bytes(c ^ k for c in t) for k in (3, 0xFE, 0xFF)],
        )
        spec(
            f"xorw_{tn}",
            f"{L} xor wide",
            [bytes(c ^ k for c in wide(t)) for k in (0, 5, 0xFF)],
        )
        spec(
            f"xoraw_{tn}",
            f"{L} xor ascii wide",
            [bytes(c ^ k for c in t) for k in (0, 7)]
            + [bytes(c ^ 7 for c in wide(t))],
        )
        spec(
            f"xornc_{tn}", f"{L} xor nocase", [t]
        )  # rejected by yara, checks acceptance gap
        # base64
        spec(f"b64_{tn}", f"{L} base64", b64(t))
        spec(f"b64w_{tn}", f"{L} base64wide", [wide(x) for x in b64(t)])
        spec(
            f"b64aw_{tn}",
            f"{L} base64 base64wide",
            b64(t) + [wide(x) for x in b64(t)],
        )
        spec(f"b64wide_{tn}", f"{L} base64 wide", [wide(x) for x in b64(t)])
    ALPHA = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210-_"
    for tn in ("ascii", "high", "mixed"):
        t = TEXTS[tn]
        spec(f"b64c_{tn}", f'{lit(t)} base64("{ALPHA}")', b64(t, ALPHA))
        spec(
            f"b64wc_{tn}",
            f'{lit(t)} base64wide("{ALPHA}")',
            [wide(x) for x in b64(t, ALPHA)],
        )
        spec(
            f"b64cnc_{tn}", f'{lit(t)} base64("{ALPHA}") nocase', b64(t, ALPHA)
        )
    spec(
        "xor_numeric_underscore",
        '"abc" xor(0x03)',
        [bytes(c ^ 3 for c in b"abc")],
    )

    # ---- hex
    def hex_sample(h, r):
        """random concrete bytes for a YARA hex string body (supports ?? nibbles ~ [n-m] alternatives)"""
        h = h.strip()
        pos = 0

        def seq(stop):
            nonlocal pos
            out = bytearray()
            while pos < len(h):
                c = h[pos]
                if c.isspace():
                    pos += 1
                    continue
                if c in stop:
                    break
                if c == "(":
                    pos += 1
                    alts = []
                    while True:
                        alts.append(seq("|)"))
                        if h[pos] == "|":
                            pos += 1
                            continue
                        pos += 1
                        break
                    out += r.choice(alts)
                    continue
                if c == "[":
                    end = h.index("]", pos)
                    body = h[pos + 1 : end].replace(" ", "")
                    pos = end + 1
                    if "-" in body:
                        a, b = body.split("-")
                        lo = int(a, 0) if a else 0
                        hi = int(b, 0) if b else lo + 3
                    else:
                        lo = hi = int(body, 0)
                    out += bytes(
                        r.randrange(256) for _ in range(r.randint(lo, hi))
                    )
                    continue
                neg = False
                if c == "~":
                    neg = True
                    pos += 1
                tok = h[pos : pos + 2]
                pos += 2
                if tok == "??":
                    out.append(r.randrange(256))
                elif tok[1] == "?":
                    hi = int(tok[0], 16)
                    cand = [hi * 16 + k for k in range(16)]
                    out.append(
                        r.choice([x for x in range(256) if (x not in cand)])
                        if neg
                        else r.choice(cand)
                    )
                elif tok[0] == "?":
                    lo = int(tok[1], 16)
                    cand = [k * 16 + lo for k in range(16)]
                    out.append(
                        r.choice([x for x in range(256) if (x not in cand)])
                        if neg
                        else r.choice(cand)
                    )
                else:
                    v = int(tok, 16)
                    out.append(
                        r.choice([x for x in range(256) if x != v])
                        if neg
                        else v
                    )
            return bytes(out)

        return seq("")

    HEXES = [
        "41 42 43 44",
        "41 42 43",
        "41 42",
        "41 ?? 43 44 45",
        "41 42 ?? ?? 45 46",
        "?? 41 42 43 44 ??",
        "41 4? 43 44 45 46",
        "41 ?2 43 44 45 46",
        "41 42 43 [2] 44 45 46",
        "41 42 43 [1-3] 44 45 46",
        "41 42 43 [0-2] 44 45 46",
        "41 42 43 [-] 44 45 46",
        "41 42 43 [2-] 44 45 46",
        "41 42 [0x1-0x3] 43 44",
        "41 42 [-3] 43 44",
        "41 42 [0o2] 43 44",
        "41 42 [\t1\n-\n3\t] 43 44",
        "41 42 43 ( 44 | 45 ) 46 47 48",
        "( 41 42 43 44 | 45 46 47 48 )",
        "( 41 42 | 43 44 ) ( 45 46 | 47 48 )",
        "( 41 42 43 | 44 ?? 46 ) 47 48 49",
        "41 42 43 ( 44 [1-2] 45 | 46 ) 47 48 49",
        "41 42 43 ( 44 | ( 45 | 46 ) ) 47 48 49",
        "( 41 | 42 ) ( 43 | 44 ) ( 45 | 46 ) ( 47 | 48 )",
        "41 42 43 ~44 45 46 47",
        "41 42 43 ~?4 45 46 47",
        "41 42 43 ~4? 45 46 47",
        "~?A 12 34 5? ~?B",
        "~?A 12 34 ?? ~?B",
        "~?A 12 34 5? ~B?",
        "~00 41 42 43 44",
        "41 42 43 44 ~00",
        "~?? 41 42 43 44",
        "41 ~?? 42 43 44",
        "~41 ~42 ~43 ~44",
        "41 42 43 ~?4 [2] 44 45 46",
        "41 ~?4 42 43 44 45 46",
        "41 42 43 [2] ?? 44 45",
        "?? ?? ?? 41 42 43 44",
        "4? 4? 4? 4? 4?",
        "41 42 43 44 (45|46)",
        "( 41 | 42 43 ) 44 45 46 47",
        "41 42 43 [4] ( 44 45 | 46 47 ) [1-2] 48 49 4A",
        "FF 25 ?? ?? ?? ?? 90 90 90",
        "e8 ?? ?? ?? ?? 83 c4 ?? 85 c0",
        "55 8b ec 83 ec ??",
        "00 00 00",
        "00 01",
        "0A 0D 0A 0D",
        "41  42\t43 44",
    ]
    for i, h in enumerate(HEXES):
        r = random.Random(f"{SEED}-{i}")
        spec(f"hex{i}", "{ " + h + " }", [hex_sample(h, r) for _ in range(4)])
        # lowercase variant of the same hex text
    spec("hex_lower", "{ ab cd ef 01 23 }", [bytes.fromhex("abcdef0123")])

    # ---- regex via sre_parse generator
    def gen(parsed, r, mode):
        out = bytearray()

        def one(op, av):
            if op is sre_c.LITERAL:
                out.append(av)
            elif op is sre_c.NOT_LITERAL:
                out.append(r.choice([x for x in range(32, 127) if x != av]))
            elif op is sre_c.ANY:
                out.append(r.choice(b"xyz019 "))
            elif op is sre_c.IN:
                allowed = []
                neg = False
                for o, a in av:
                    if o is sre_c.NEGATE:
                        neg = True
                    elif o is sre_c.LITERAL:
                        allowed.append(a)
                    elif o is sre_c.RANGE:
                        allowed += list(range(a[0], a[1] + 1))
                    elif o is sre_c.CATEGORY:
                        cat = {
                            sre_c.CATEGORY_DIGIT: b"0123456789",
                            sre_c.CATEGORY_WORD: b"abcXYZ_09",
                            sre_c.CATEGORY_SPACE: b" \t\n",
                            sre_c.CATEGORY_NOT_DIGIT: b"abc!",
                            sre_c.CATEGORY_NOT_WORD: b"!- .",
                            sre_c.CATEGORY_NOT_SPACE: b"abc0",
                        }[a]
                        allowed += list(cat)
                if neg:
                    allowed = [x for x in range(33, 127) if x not in allowed]
                out.append(r.choice(allowed))
            elif op is sre_c.BRANCH:
                for x in r.choice(av[1]):
                    one(*x)
            elif op is sre_c.SUBPATTERN:
                for x in av[3]:
                    one(*x)
            elif op in (sre_c.MAX_REPEAT, sre_c.MIN_REPEAT):
                lo, hi, sub = av
                hi = min(hi, lo + 3)
                n = {"min": lo, "max": hi, "rand": r.randint(lo, hi)}[
                    mode if mode != "rand" else "rand"
                ]
                for _ in range(n):
                    for x in sub:
                        one(*x)
            elif op is sre_c.AT:
                pass
            elif op is sre_c.CATEGORY:
                one(sre_c.IN, [(sre_c.CATEGORY, av)])
            else:
                raise ValueError(f"cannot generate {op}")

        for op, av in parsed:
            one(op, av)
        return bytes(out)

    REGEXES = [
        r"hello world",
        r"abc?def",
        r"abcd*ef",
        r"abc{0,2}def",
        r"xyz(abc)?qwe",
        r"xyz(abc|def)qwe",
        r"abcde|fghij",
        r"abc\d+def",
        r"abc\.def",
        r"^MZabc",
        r"ab[cx]def",
        r"ab\x00\x41def",
        r"hello\sworld",
        r"x(ab(cd|ef)gh|ijkl)y",
        r"q(abc+|xyz)w",
        r"abcd.*efgh",
        r"abc\wdef",
        r"abc\Sdef",
        r"abc\{def",
        r"abc{2}def",
        r"abc[^x]def",
        r"x(abc|def)+y",
        r"abc|def|ghi",
        r"a.c.e.g",
        r"ab\tcd",
        r"ab\ncd",
        r"abcd$",
        r"a[bc]{2}def",
        r"[a-c]{3}xyz",
        r"abc\/def",
        r"ab\-cd",
        r"ab\]cd",
        r"ab\[cd",
        r"(abc|d)efg",
        r"(abcd|efgh)?ijk",
        r"(abcd|efgh)ijk*",
        r"abcd{1,}",
        r"abcdef\b",
        r"\babcd\b",
        r"abc\Wdef",
        r"abc\Ddef",
        r"abc\\w+def",
        r"a\\\\b",
        r"foo(bar|baz)(qux|quux)end",
        r"(ab|cd)(ef|gh)",
        r"http://[a-z]+\.com/x",
        r"\x41\x42\x43\x44",
        r"a{3}b{3}c{3}",
        r"aaa+bbb",
        r"abc\x41?def",
        r"abc\.?def",
        r"abc\\?def",
        r"zażółć",
        r"caf\xe9bar",
        r"x(abc|)y",
        r"(ab\x00c|defg)hij",
        r"[a-z]+@[a-z]+",
        r"\w+\.dll",
        r"(?:abc)+d",
        r"abc(def)?",
        r"ab+c+d+e",
        r"ab*cd*ef*g",
        r"^abcd",
        r"abcd.efgh",
        r"abc.{3,5}def",
        r"[\x41-\x44]{3}xyz",
        r"abc[\x00-\x20]def",
        r"abcdef\x00\x00",
        r"\x00\x00abcdef",
        r"(a|b)cdefg",
        r"abcdefg(h|i)",
        r"a(b|c)(d|e)(f|g)hij",
        r"\\\\server\\share",
        r"abc\\",
        r"c:\\windows\\system32",
        r"\.exe\b",
        r"%[0-9a-f]{2}abc",
        r"[0-9]{4}",
        r"[0-9]+",
        r"abc[0-9]{2,}",
    ]
    REGEX_UNGEN = {  # YARA-only syntax the python generator can't parse: (pattern, samples)
        r"[[:alpha:]]abcd": [b"zabcd"],
        r"abc[[:digit:]]def": [b"abc5def"],
        r"abc[[:^digit:]]def": [b"abcXdef"],
        r"abc[[:space:]]def": [b"abc def"],
        r"abc{ 2 }def": [b"abccdef"],
        r"abc{2, 3}def": [b"abcccdef"],
        r"abc{ 1,2}def": [b"abcdef"],
        r"abc{2 ,}def": [b"abcccdef"],
        r"abc{,3}def": [b"abcdef"],
        r"abc\qdef": [b"abcqdef"],
        r"abc\ydef": [b"abcydef"],
        r"abc\ldef": [b"abcldef"],
        r"ab\cdef": [b"abcdef"],
        r"ab\edef": [b"abedef"],
        r"abc\Ndef": [b"abcNdef"],
        r"abc[\w]def": [b"abcwdef"],
        r"abc[\d-z]def": [b"abc5def"],
        r"ab[a&&b]cd": [b"abacd"],
        r"ab[a--b]cd": [b"abacd"],
        r"ab[[a]]cd": [b"abacd"],
        r"abc[\s\S]def": [b"abcXdef"],
        r"abc\pLdef": [b"abcpLdef"],
        r"abc\p{L}def": [b"abcp{L}def"],
        r"abc\u0041def": [b"abcAdef"],
        r"abc\x{41}def": [b"abcAdef"],
        r"abc\07def": [b"abc\x07def"],
        r"abc\0def": [b"abc\x00def"],
        r"abc\100def": [b"abc@def"],
        r"abc\rdef": [b"abc\rdef"],
        r"abc\fdef": [b"abc\x0cdef"],
        r"abc\adef": [b"abc\x07def"],
        r"abc\vdef": [b"abc\x0bdef"],
        r"abc\Bdef": [b"abcdef"],
        r"abc\bdef": [b"abcdef", b"abc def"],
        r"abc.\xdef": [b"abcXdef"],
        r"(abc|def|g)hij": [b"ghij"],
        r"abc\x4": [b"abc\x04"],
        r"a[b]c": [b"abc"],
        r"a\bcdef": [b"acdef"],
        r"abc\ndef": [b"abc\ndef"],
        r"[abc]def": [b"adef"],
        r"abc[def]": [b"abcd"],
        r"(?s)abcdef": [b"abcdef"],
        r"abc(?#c)def": [b"abcdef"],
        r"\w{5}abc": [b"hello abc", b"helloabc"],
    }

    def rx_variants(pat, r):
        if pat in REGEX_UNGEN:
            return REGEX_UNGEN[pat]
        try:
            parsed = sre_parse.parse(pat.replace("\\/", "/"))
        except Exception:
            return []
        outs = []
        for mode in ("min", "max", "rand", "rand"):
            try:
                outs.append(gen(parsed, r, mode))
            except Exception:
                pass
        return outs

    for i, pat in enumerate(list(REGEXES) + list(REGEX_UNGEN)):
        r = random.Random(f"{SEED}-rx-{i}")
        base = rx_variants(pat, r)
        if not base:
            continue
        body = pat
        spec(f"rx{i}", f"/{body}/", base)
        spec(
            f"rx{i}_i", f"/{body}/i", base + [swapcase_ascii(b) for b in base]
        )
        spec(
            f"rx{i}_nc",
            f"/{body}/ nocase",
            base + [swapcase_ascii(b) for b in base],
        )
        spec(f"rx{i}_w", f"/{body}/ wide", [wide(b) for b in base])
        spec(
            f"rx{i}_aw", f"/{body}/ ascii wide", base + [wide(b) for b in base]
        )
        spec(
            f"rx{i}_wnc",
            f"/{body}/ wide nocase",
            [wide(swapcase_ascii(b)) for b in base],
        )
        spec(f"rx{i}_is", f"/{body}/is", base)
        spec(
            f"rx{i}_fw", f"/{body}/ fullword", [b" " + b + b" " for b in base]
        )

    # ---------------------------------------------------------------- rule assembly
    def mk_rule(name, strs, cond, mods=""):
        body = ""
        if strs:
            body = "  strings:\n" + "".join(
                f"    {i} = {d}\n" for i, d in strs
            )
        return f"{mods}rule {name} {{\n{body}  condition:\n    {cond}\n}}\n"

    def samples_for(vs_lists, k=4, extra=()):
        """vs_lists: per-string list of variants. produce subsets-concatenations"""
        outs = [b"", b"nothing here at all"]
        outs.append(b"\x00\x01".join(rnd.choice(v) for v in vs_lists if v))
        for _ in range(k):
            picks = [
                rnd.choice(v) for v in vs_lists if v and rnd.random() < 0.6
            ]
            rnd.shuffle(picks)
            outs.append(b" ... ".join(picks))
        outs += list(extra)
        return outs

    # single-string rules, every spec, every variant + near-miss
    for name, decl, vs in SPECS:
        rule = mk_rule("r", [("$a", decl)], "$a")
        for j, v in enumerate(vs[:6]):
            for p in padded(v)[:1]:
                add(f"single/{name}#{j}", "single", rule, p)
        add(f"single/{name}#none", "single", rule, b"no match here")
        # same string anonymous, via 'any of them', and in 'all of them'
        rule_anon = mk_rule("r", [("$", decl)], "any of them")
        if vs:
            add(f"anon/{name}", "anon", rule_anon, padded(vs[0])[0])

    # conditions over a mix of specs (pool = specs YARA-X accepts, otherwise most multi-string rules are just compile errors)
    POOL = []
    for sp in SPECS:
        try:
            _compile(mk_rule("r", [("$a", sp[1])], "$a"))
            POOL.append(sp)
        except Exception:
            pass
    CONDS = [
        ("and", "$a and $b"),
        ("or", "$a or $b"),
        ("not", "$a and not $b"),
        ("any_them", "any of them"),
        ("all_them", "all of them"),
        ("2of", "2 of them"),
        ("1of_set", "1 of ($a, $b)"),
        ("2of_set", "2 of ($a, $b, $c)"),
        ("any_wild", "any of ($s*)"),
        ("all_wild", "all of ($s*)"),
        ("2_wild", "2 of ($s*)"),
        ("cnt_gt0", "#a > 0 and $b"),
        ("cnt_gt_neg1", "#a > -1 and $b"),
        ("cnt_lt1", "#a < 1 and $b"),
        ("neg_lt", "-1 < #a and $b"),
        ("zero_lt", "0 < #a and $b"),
        ("cnt_ge0", "#a >= 0 and $b"),
        ("cnt_ge1", "#a >= 1 and $b"),
        ("cnt_eq0", "#a == 0 and $b"),
        ("cnt_eq1", "#a == 1 and $b"),
        ("cnt_eq2", "#a == 2"),
        ("cnt_ne", "#a != 1 and $b"),
        ("cnt_le0", "#a <= 0 and $b"),
        ("0_le", "0 <= #a and $b"),
        ("1_le", "1 <= #a and $b"),
        ("cnt_gt_arith", "#a > 0 - 1 and $b"),
        ("cnt_gt_minus", "#a > -1 or $b"),
        ("cnt_lt_or", "#a < 1 or $b"),
        ("cnt_gt_cnt", "#a > #b"),
        ("cnt_ge_cnt", "#a >= #b"),
        ("cnt_in", "#a in (0..10) > 0"),
        ("at", "$a at 0 or $b"),
        ("in_range", "$a in (0..100) and $b"),
        ("not_a", "not $a"),
        ("not_a_or_b", "not $a or $b"),
        ("not_not", "not (not $a)"),
        ("not_paren", "not ($a and $b)"),
        ("ne_false", "($a == false) and $b"),
        ("paren_gt", "($a) > -1 and $b"),
        ("filesize", "filesize < 100 and $a"),
        ("filesize_or", "filesize < 5 or $a"),
        ("filesize_big", "filesize > 1000000 or $a"),
        ("true_or", "true or $a"),
        ("false_and", "false and $a"),
        ("true_and", "true and $a"),
        ("for_any", "for any of them : ($)"),
        ("for_all", "for all of them : ($)"),
        ("for_2", "for 2 of ($s*) : ($)"),
        ("percent", "50% of them"),
        ("none_of", "none of them"),
        ("none_set", "none of ($a, $b)"),
        ("mixed", "($a or $b) and not $c"),
        ("mixed2", "$a and ($b or $c)"),
        ("mixed3", "any of ($a, $b) and $c"),
        ("not_of", "not any of them"),
        ("not_all", "not all of them"),
        ("offset", "@a[1] < 100 or $b"),
        ("len", "!a[1] > 0 or $b"),
        ("1of_them_cnt", "1 of them and #a > 0"),
        ("2of_cnt", "2 of ($a, $b) or #c > 0"),
        ("1_of_wild_not", "1 of ($s*) and not $c"),
    ]
    chosen_specs = SPECS[:]
    rnd.shuffle(chosen_specs)

    for cname, cond in CONDS:
        for rep in range(14):
            trio = [rnd.choice(POOL) for _ in range(3)]
            uses_s = "$s*" in cond or "($s" in cond
            ids = ["$s1", "$s2", "$s3"] if uses_s else ["$a", "$b", "$c"]
            keep = [
                j
                for j, i in enumerate(ids)
                if uses_s
                or i in cond
                or (i[1:] + ",") in cond
                or ("#" + i[1]) in cond
                or ("@" + i[1]) in cond
                or ("!" + i[1]) in cond
                or "of them" in cond
                or "$)" in cond
            ]
            if "of them" in cond or uses_s:
                keep = [0, 1, 2]
            strs = [(ids[j], trio[j][1]) for j in keep]
            c2 = cond
            # also an anonymous variant for wildcard conditions
            rule = mk_rule("r", strs, c2)
            for sm in samples_for([trio[j][2] for j in keep], 5):
                add(f"cond/{cname}/{rep}", f"cond/{cname}", rule, sm)
            if uses_s:
                rule2 = mk_rule(
                    "r",
                    [
                        ("$", trio[0][1]),
                        (ids[1], trio[1][1]),
                        ("$", trio[2][1]),
                    ],
                    cond,
                )
                for sm in samples_for([s[2] for s in trio], 5):
                    add(f"cond/{cname}/{rep}anon", f"cond/{cname}", rule2, sm)

    # rule-level modifiers, references, multiple rules
    combos = []
    for _ in range(60):
        a, b, c = rnd.choice(POOL), rnd.choice(POOL), rnd.choice(POOL)
        combos.append((a, b, c))
    for k, (a, b, c) in enumerate(combos):
        for m1, m2 in itertools.product(
            ["", "private ", "global ", "global private "], repeat=2
        ):
            if rnd.random() > 0.25:
                continue
            mc = rnd.choice(
                [
                    "$c",
                    "$c and p1",
                    "$c or g1",
                    "g1 and p1",
                    "p1 or $c",
                    "g1",
                    "p1",
                    "all of them and g1",
                ]
            )
            src = (
                mk_rule("g1", [("$a", a[1])], "$a", m1)
                + mk_rule("p1", [("$b", b[1])], "$b", m2)
                + mk_rule(
                    "main",
                    [("$c", c[1])] if ("$c" in mc or "them" in mc) else [],
                    mc,
                )
            )
            for sm in samples_for([a[2], b[2], c[2]], 5):
                add(f"rules/{k}/{m1.strip()}-{m2.strip()}", "rules", src, sm)
    # every rule set: only-global, only-private, empty
    for src, nm in [
        (mk_rule("g", [("$a", '"abcdef"')], "$a", "global "), "only_global"),
        (
            mk_rule("g", [("$a", '"abcdef"')], "$a", "global private "),
            "only_global_private",
        ),
        (mk_rule("p", [("$a", '"abcdef"')], "$a", "private "), "only_private"),
        (mk_rule("e", [], "true"), "no_strings_true"),
        (mk_rule("e", [], "filesize < 10"), "filesize_only"),
        (mk_rule("e", [], "uint16(0) == 0x5a4d"), "uint16"),
        (mk_rule("e", [], "false"), "false"),
        (
            'rule a { condition: true } rule b { strings: $a = "abcdef" condition: $a }',
            "true_rule_plus",
        ),
    ]:
        for sm in (b"abcdef", b"zzz", b"MZ\x90\x00abcdef", b""):
            add(f"ruleset/{nm}", "ruleset", src, sm)
    for condition in [
        "filesize < 64",
        "filesize > 3",
        "filesize >= 1",
        "filesize == 0",
        "filesize == 64",
        "filesize >= 1 and (filesize <= 3 and true)",
        "filesize == 0 or filesize >= 64",
        "not (filesize > 1 and filesize < 64)",
    ]:
        src = mk_rule("r", [], condition)
        for size in (0, 1, 2, 3, 4, 63, 64, 65):
            add(f"filesize/{condition}/{size}", "condition", src, bytes(size))
    # import/modules
    for cond in [
        "pe.is_dll() or $a",
        "math.entropy(0, filesize) > 1 and $a",
        "uint16(0) == 0x5a4d and $a",
        "uint32(0) == 0x464c457f or $a",
        'hash.md5(0, filesize) == "d41d8cd98f00b204e9800998ecf8427e" or $a',
    ]:
        imp = (
            "pe"
            if "pe." in cond
            else (
                "math"
                if "math" in cond
                else ("hash" if "hash" in cond else None)
            )
        )
        pre = f'import "{imp}"\n' if imp else ""
        for sm in (b"MZ\x90\x00abcdef", b"abcdef", b"\x7fELFabcdef", b""):
            add(
                f"module/{cond[:20]}",
                "module",
                pre + mk_rule("r", [("$a", '"abcdef"')], cond),
                sm,
            )
    # tags, meta, multiline conditions, comments, escaped
    add(
        "syntax/tags",
        "syntax",
        'rule r : tag1 tag2 { meta: a = "x" strings: $a = "abcdef" condition: $a }',
        b"abcdef",
    )
    add(
        "syntax/comments",
        "syntax",
        'rule r { /* c */ strings: $a = "abcdef" // x\n condition: $a /* y */ }',
        b"abcdef",
    )
    add(
        "syntax/hex_comment",
        "syntax",
        "rule r { strings: $a = { 41 42 // c\n 43 /* d */ 44 } condition: $a }",
        b"ABCD",
    )
    add(
        "syntax/weird_ident",
        "syntax",
        'rule r_1 { strings: $a_b = "abcdef" $_x = "ghijkl" condition: $a_b or $_x }',
        b"ghijkl",
    )
    add(
        "syntax/case_sens_ident",
        "syntax",
        'rule r { strings: $A = "abcdef" $a = "ghijkl" condition: $a }',
        b"ghijkl",
    )
    add(
        "syntax/wildcard_prefix",
        "syntax",
        'rule r { strings: $abc1 = "abcdef" $abd = "ghijkl" condition: any of ($abc*) }',
        b"ghijkl abcdef",
    )
    add(
        "syntax/wildcard_prefix2",
        "syntax",
        'rule r { strings: $abc1 = "abcdef" $abd = "ghijkl" condition: all of ($ab*) }',
        b"ghijkl abcdef",
    )
    add(
        "syntax/wildcard_prefix3",
        "syntax",
        'rule r { strings: $abc1 = "abcdef" $abd = "ghijkl" condition: 1 of ($abc*, $abd) }',
        b"ghijkl",
    )
    add(
        "syntax/wildcard_sets",
        "syntax",
        'rule r { strings: $a1 = "abcdef" $a2 = /[0-9]{4}/ $b1 = "ghijkl" condition: any of ($a*) and any of ($b*) }',
        b"ghijkl 1234",
    )
    add(
        "syntax/of_zero",
        "syntax",
        'rule r { strings: $a = "abcdef" condition: 0 of them }',
        b"zz",
    )
    add(
        "syntax/of_too_many",
        "syntax",
        'rule r { strings: $a = "abcdef" condition: 5 of them }',
        b"abcdef",
    )
    add(
        "syntax/of_same_str_twice",
        "syntax",
        'rule r { strings: $a = "abcdef" $b = "ghijkl" condition: 2 of ($a, $a) }',
        b"abcdef",
    )
    add(
        "syntax/of_wild_overlap",
        "syntax",
        'rule r { strings: $a = "abcdef" $b = "ghijkl" condition: 2 of ($a, $a*, $b) }',
        b"abcdef",
    )
    add(
        "syntax/rule_ref_chain",
        "syntax",
        'rule a { strings: $x = "abcdef" condition: $x } rule b { condition: a } rule c { strings: $y = "ghijkl" condition: b and $y }',
        b"abcdef ghijkl",
    )
    add(
        "syntax/rule_ref_or",
        "syntax",
        'rule a { strings: $x = "abcdef" condition: $x } rule b { strings: $y = "ghijkl" condition: a or $y }',
        b"abcdef",
    )
    add(
        "syntax/rule_ref_not",
        "syntax",
        'rule a { strings: $x = "abcdef" condition: $x } rule b { strings: $y = "ghijkl" condition: not a and $y }',
        b"ghijkl",
    )
    add(
        "syntax/rule_ref_not_only",
        "syntax",
        'rule a { strings: $x = "abcdef" condition: $x } rule b { condition: not a }',
        b"zzz",
    )
    add(
        "syntax/big_xor_and_regex",
        "syntax",
        'rule r { strings: $a = "abcdef" xor $b = /ab[cx]d.{3,5}z/ condition: $a or $b }',
        bytes(c ^ 9 for c in b"abcdef"),
    )

    # ---------------------------------------------------------------- fuzzers (CRAFTED_FUZZ=N per fuzzer)
    NF = nfuzz

    def rhex(r, depth=0):
        toks = []
        for _ in range(r.randint(2, 8)):
            k = r.random()
            if k < 0.45:
                toks.append(f"{r.randrange(256):02X}")
            elif k < 0.55:
                toks.append("??")
            elif k < 0.62:
                toks.append(f"{r.randrange(16):X}?")
            elif k < 0.69:
                toks.append(f"?{r.randrange(16):X}")
            elif k < 0.75:
                toks.append(
                    "~"
                    + r.choice(
                        [
                            f"{r.randrange(256):02X}",
                            f"?{r.randrange(16):X}",
                            f"{r.randrange(16):X}?",
                        ]
                    )
                )
            elif k < 0.85:
                a = r.randint(0, 3)
                toks.append(
                    r.choice(
                        [
                            f"[{a}]",
                            f"[{a}-{a + r.randint(0, 3)}]",
                            f"[{a}-]",
                            "[-]",
                        ]
                    )
                )
            elif depth < 2:
                alts = [rhex(r, depth + 1) for _ in range(r.randint(2, 3))]
                toks.append("( " + " | ".join(alts) + " )")
            else:
                toks.append(f"{r.randrange(256):02X}")
        h = " ".join(toks)
        # yara requires a hex string not to begin/end with a jump, and alternatives not to be empty
        return h

    def rrx(r, depth=0):
        def atom():
            k = r.random()
            if k < 0.4:
                return "".join(
                    r.choice("abcdefxyz019_") for _ in range(r.randint(1, 5))
                )
            if k < 0.46:
                return r.choice(
                    [
                        r"\.",
                        r"\\",
                        r"\x41",
                        r"\x00",
                        r"\n",
                        r"\t",
                        r"\/",
                        r"\-",
                        r"\]",
                        r"\{",
                        r"\(",
                        r"\*",
                        r"\xe9",
                        r"\x7f",
                    ]
                )
            if k < 0.58:
                return r.choice(
                    [r"\d", r"\w", r"\s", r"\D", r"\W", r"\S", "."]
                )
            if k < 0.68:
                return r.choice(
                    [
                        "[a-c]",
                        "[^x]",
                        "[0-9a-f]",
                        "[abc]",
                        "[\\x41-\\x44]",
                        "[\\w]",
                        "[\\d.]",
                        "[-a]",
                        "[a-]",
                        "[]a]",
                        "[^\\n]",
                    ]
                )
            if k < 0.72:
                return r.choice(["^", "$", r"\b", r"\B"])
            if depth < 3:
                alts = [rrx(r, depth + 1) for _ in range(r.randint(1, 3))]
                return "(" + "|".join(alts) + ")"
            return "ab"

        parts = []
        for _ in range(r.randint(1, 5)):
            a = atom()
            if (
                r.random() < 0.3
                and a not in ("^", "$")
                and not a.startswith("\\b")
            ):
                a = (
                    "(" + a + ")"
                    if len(a) > 1
                    and not a.startswith("(")
                    and not a.startswith("[")
                    and not a.startswith("\\")
                    else a
                ) + r.choice(
                    [
                        "?",
                        "*",
                        "+",
                        "{2}",
                        "{1,3}",
                        "{0,2}",
                        "{2,}",
                        "+?",
                        "*?",
                        "{ 2 }",
                        "{1, 2}",
                    ]
                )
            parts.append(a)
        return "".join(parts)

    def rcond(r, ids, depth=0):
        k = r.random()
        if depth > 2 or k < 0.35:
            i = r.choice(ids)
            return r.choice(
                [
                    i,
                    i,
                    i,
                    f"#{i[1:]} > 0",
                    f"#{i[1:]} >= 1",
                    f"#{i[1:]} > -1",
                    f"#{i[1:]} < 1",
                    f"#{i[1:]} == 1",
                    f"{i} at 0",
                    f"{i} in (0..100)",
                    f"#{i[1:]} >= 0",
                    f"#{i[1:]} == 0",
                    f"-1 < #{i[1:]}",
                    f"#{i[1:]} <= 0",
                ]
            )
        if k < 0.55:
            return (
                f"({rcond(r, ids, depth + 1)} and {rcond(r, ids, depth + 1)})"
            )
        if k < 0.75:
            return (
                f"({rcond(r, ids, depth + 1)} or {rcond(r, ids, depth + 1)})"
            )
        if k < 0.82:
            return f"not {rcond(r, ids, depth + 1)}"
        if k < 0.92:
            n = r.choice(["any", "all", "1", "2", "3", "none"])
            sel = r.choice(
                [
                    "them",
                    "("
                    + ", ".join(r.sample(ids, r.randint(1, len(ids))))
                    + ")",
                    "($*)",
                    "($s*)",
                ]
            )
            return f"{n} of {sel}"
        return f"({rcond(r, ids, depth + 1)})"

    if NF:
        fr = random.Random(f"fuzz-{SEED}")
        for i in range(NF):
            h = rhex(fr)
            r2 = random.Random(f"{SEED}-h{i}")
            vs = [hex_sample(h, r2) for _ in range(4)]
            rule = mk_rule("r", [("$a", "{ " + h + " }")], "$a")
            for j, v in enumerate(vs):
                add(
                    f"fuzz/hex{i}#{j}",
                    "fuzz-hex",
                    rule,
                    rnd.choice(PAD) + v + rnd.choice(PAD),
                )
        for i in range(NF * 2):
            pat = rrx(fr)
            r2 = random.Random(f"{SEED}-x{i}")
            try:
                parsed = sre_parse.parse(
                    pat.replace("\\/", "/")
                    .replace("{ 2 }", "{2}")
                    .replace("{1, 2}", "{1,2}")
                )
            except Exception:
                continue
            vs = []
            for mode in ("min", "max", "rand"):
                try:
                    vs.append(gen(parsed, r2, mode))
                except Exception:
                    pass
            if not vs:
                continue
            for mod, tf in (
                ("", lambda b: [b]),
                ("i", lambda b: [b, swapcase_ascii(b)]),
                (" nocase", lambda b: [b, swapcase_ascii(b)]),
                (" wide", lambda b: [wide(b)]),
                (" ascii wide", lambda b: [b, wide(b)]),
                (" wide nocase", lambda b: [wide(swapcase_ascii(b))]),
                (" fullword", lambda b: [b" " + b + b" "]),
            ):
                sfx = ("/" + mod) if mod == "i" else ("/" + mod)
                decl = (
                    f"/{pat}{sfx if mod == 'i' else '/' + mod}"
                    if False
                    else (f"/{pat}/i" if mod == "i" else f"/{pat}/{mod}")
                )
                rule = mk_rule("r", [("$a", decl)], "$a")
                for j, v in enumerate(vs):
                    for w_ in tf(v)[:2]:
                        add(
                            f"fuzz/rx{i}{mod.strip()}#{j}",
                            "fuzz-regex",
                            rule,
                            rnd.choice(PAD) + w_ + rnd.choice(PAD),
                        )
        for i in range(NF * 2):
            ks = [rnd.choice(POOL) for _ in range(rnd.randint(2, 4))]
            ids = (
                ["$s1", "$s2", "$s3", "$s4"][: len(ks)]
                if fr.random() < 0.4
                else ["$a", "$b", "$c", "$d"][: len(ks)]
            )
            strs = [
                (
                    ("$" if fr.random() < 0.15 and ids[0] == "$s1" else idn),
                    k[1],
                )
                for idn, k in zip(ids, ks, strict=True)
            ]
            cond = rcond(fr, ids)
            rule = mk_rule("r", strs, cond)
            for sm in samples_for([k[2] for k in ks], 6):
                add(f"fuzz/cond{i}", "fuzz-cond", rule, sm)

    for w in windows:
        cases += near_cases(SEED, w, avg)
    cases += near_fixed()
    cases += named_cases() + fact_cases()
    seen = set()
    res = []
    for cid, grp, rule, data in cases:
        if (rule, data) not in seen:
            seen.add((rule, data))
            res.append({"id": cid, "group": grp, "rule": rule, "sample": data})
    return res


# ---- matches across chunk cuts ---------------------------------------------


def ends(c, stretch):
    """Whether a chunk whose hashed bytes are these ends after them."""
    h = 0
    for b in stretch:
        h = ((h << 1) + GEAR[b]) & _M
    return not h & c.mask_s


def force_cut(c, buf, pos, free):
    """Set buf at the two indices in `free`, shortly before pos, so that a
    chunk ends at pos if the one it is in starts where it does now."""
    s = max([0] + [x for x in c.cuts(bytes(buf[:pos])) if x < pos])
    if pos - s <= c.mn or min(free) < s + c.mn:
        return False
    h = 0
    for j in range(s + c.mn, pos):
        h = ((h << 1) + (0 if j in free else GEAR[buf[j]])) & _M
    sa, sb = (pos - 1 - f for f in free)
    for x in range(256):
        t = h + (GEAR[x] << sa)
        for y in range(256):
            if not (t + (GEAR[y] << sb)) & _M & c.mask_s:
                buf[free[0]], buf[free[1]] = x, y
                return True
    return False


def plant_across_cut(c, rnd, make, k, free=None, size=12000):
    """Random bytes holding a payload from make() with a chunk cut after its
    first k bytes, checked by chunking the result; returns (file, final
    payload). The cut is forced through two bytes: just before the payload
    when k <= 48 (closer to the cut they decide the hash's top bits), else
    the payload offsets in `free`. Without those, new payloads are drawn
    until one ends a chunk at k."""
    for _ in range(40):
        d = bytearray(rnd.randbytes(size))
        s = rnd.choice([0, *c.cuts(bytes(d))])
        # close after the chunk's minimum, so the hash covers few bytes
        pos = s + c.mn + (k + 2 if k <= 48 else 2) + rnd.randrange(16)
        start = pos - k
        payload = make()
        if start < 2 or start + len(payload) > len(d):
            continue
        if k <= 48:
            idx = (start - 2, start - 1)
        elif free is not None:
            idx = tuple(start + f for f in free)
        else:
            idx = None
            for _ in range(1 << 17):
                d[start : start + len(payload)] = payload
                if ends(c, d[s + c.mn : pos]):
                    break
                payload = make()
            else:
                continue
        d[start : start + len(payload)] = payload
        if idx is not None and not force_cut(c, d, pos, idx):
            continue
        if pos in c.cuts(bytes(d)):
            return bytes(d), bytes(d[start : start + len(payload)])
    raise RuntimeError("could not plant across a cut")


def _esc(b):
    return "".join(
        chr(x) if 0x20 <= x < 0x7F and x not in b'"\\' else f"\\x{x:02x}"
        for x in b
    )


def _wide(b):
    return bytes(y for x in b for y in (x, 0))


def b64_patterns(s):
    """What YARA-X searches for `s base64`: one string per alignment."""
    out = []
    for i in range(3):
        p = (b"XX" + s)[i:]
        e = base64.b64encode(p).rstrip(b"=")
        out.append(e[(3, 2, 0)[i] : len(e) - (1 if len(p) % 3 else 0)])
    return out


ALNUM = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def near_kinds(rnd, w):
    """Per pattern kind, the sizes to try around window w and a builder:
    size -> (make, offset and length of the match in the payload,
    declaration from the final payload, payload offsets free for a cut
    after k bytes)."""
    key = rnd.choice([1, 2])

    def text(n):
        return bytes(rnd.choice(ALNUM) for _ in range(n))

    def rx(b):
        return "".join(chr(x) if x in ALNUM else f"\\x{x:02x}" for x in b)

    def flat(n, enc, decl, free):
        return (lambda: enc(text(n)), 0, len(enc(b"x" * n)), decl, free)

    def pair(k):
        return (k - 2, k - 1) if k >= 2 else None

    def wpair(k):
        return (k - 3, k - 1) if k >= 3 and k % 2 else None

    def b64(n, j, wide):
        enc = _wide if wide else (lambda b: b)
        raw = text(n)
        payload = enc(base64.b64encode(rnd.randbytes(j) + raw + b"..."))
        pat = enc(next(p for p in b64_patterns(raw) if enc(p) in payload))
        off, mod = payload.index(pat), "base64wide" if wide else "base64"

        def make():
            raw = text(n)
            return enc(base64.b64encode(rnd.randbytes(j) + raw + b"..."))

        def decl(p):
            raw = base64.b64decode(p[:: 2 if wide else 1])[j : j + n]
            return f'"{_esc(raw)}" {mod}'

        return (make, off, len(pat), decl, lambda k: None)

    def b64_sizes(wide):
        def longest(n):
            return max(map(len, b64_patterns(b"x" * n))) * (1 + wide)

        under = [n for n in range(3, w) if longest(n) <= w]
        over = [n for n in range(3, w + 3) if longest(n) > w]
        sizes = {under[-1], over[0]} if under else {over[0]}
        sizes |= {n for n in under if longest(n) == w - 1}
        return sorted((n, j) for n in sizes for j in range(3))

    def hexp(n):
        def make():
            jump = rnd.randbytes(n - 12)
            nib = bytes([0x40 | rnd.randrange(16)])
            return text(3) + b"WXYZ" + rnd.randbytes(1) + nib + jump + text(3)

        def decl(p):
            return "{ %s ( 41 42 43 44 | 57 58 59 5A ) ?? 4? [0-%d] %s }" % (
                p[:3].hex(" "),
                len(p) - 12,
                p[-3:].hex(" "),
            )

        return (make, 0, n, decl, lambda k: pair(k) if k >= 11 else None)

    def regex(n):
        def make():
            digits = bytes(rnd.choice(b"0123456789") for _ in range(n - 14))
            return text(3) + b"WXYZTAIL" + digits + text(3)

        def decl(p):
            return (
                f"/{rx(p[:3])}(ABCD|WXYZ)(TAIL)?[0-9]{{0,{len(p) - 14}}}"
                f"{rx(p[-3:])}/"
            )

        return (make, 0, n, decl, lambda k: pair(k) if k >= n - 1 else None)

    near = [w - 1, w, w + 1]
    half = [(w - 1) // 2, w // 2, w // 2 + 1]
    unxor = lambda p: bytes(x ^ key for x in p)  # noqa: E731
    return {
        "plain": (
            near,
            lambda n: flat(n, bytes, lambda p: f'"{_esc(p)}"', pair),
        ),
        "nocase": (
            near,
            lambda n: flat(
                n,
                lambda b: bytes(
                    x ^ 0x20 if chr(x).isalpha() and rnd.random() < 0.5 else x
                    for x in b
                ),
                lambda p: f'"{_esc(p.swapcase())}" nocase',
                pair,
            ),
        ),
        "xor": (
            near,
            lambda n: flat(
                n, unxor, lambda p: f'"{_esc(unxor(p))}" xor(1-2)', pair
            ),
        ),
        "wide": (
            half,
            lambda n: flat(
                n, _wide, lambda p: f'"{_esc(p[::2])}" ascii wide', wpair
            ),
        ),
        "widexor": (
            half,
            lambda n: flat(
                n,
                lambda b: unxor(_wide(b)),
                lambda p: f'"{_esc(unxor(p[::2]))}" wide xor(1-2)',
                wpair,
            ),
        ),
        "b64": (b64_sizes(False), lambda nj: b64(*nj, False)),
        "b64wide": (b64_sizes(True), lambda nj: b64(*nj, True)),
        "hex": ([n for n in near if n >= 12], hexp),
        "regex": ([n for n in near if n >= 14], regex),
    }


def near_cases(seed, w=256, avg=4096):
    """Patterns whose encoded matches are about w-1, w and w+1 bytes long,
    planted so that a chunk cut falls right after the first byte of the
    match, before its last byte, or in between. A segment with window w
    that checks a longer one inside one chunk or seam loses it."""
    c = Chunker(w, avg)
    rnd = random.Random(f"{seed}-near-{w}-{avg}")
    out = []
    for kind, (sizes, build) in near_kinds(rnd, w).items():
        for size in sizes:
            make, off, mlen, decl, free = build(size)
            for k in [1, mlen - 1, rnd.randrange(2, max(3, mlen - 1))]:
                at = off + k
                if at > 48 and free(at) is None and k != mlen - 1:
                    continue
                # A payload can hold a cut of its own: then try another.
                for _ in range(20):
                    try:
                        data, p = plant_across_cut(c, rnd, make, at, free(at))
                        break
                    except RuntimeError:
                        continue
                else:
                    raise RuntimeError(f"no plant for {kind} {size} @{k}")
                rule = f"rule r {{ strings: $a = {decl(p)} condition: $a }}"
                cid = f"near{w}/{kind}{size}@{k}".replace(" ", "")
                out.append((cid, "near", rule, data))
    # ABCD Q* WXYZ: no chunk or seam holds w+1 of it after the first byte
    m = b"ABCD" + b"Q" * (w - 7) + b"WXYZ"
    for x in (m, m[1:]):
        data, _ = plant_across_cut(c, rnd, lambda x=x: x, 1)
        rule = f'rule r {{ strings: $a = "{x.decode()}" condition: $a }}'
        out.append((f"near{w}/abcd{len(x)}", "near", rule, data))
    return out


def near_fixed():
    """Conditions over strings that stay file level."""
    rnd = random.Random(5)
    far = b"ABCD" + rnd.randbytes(40000) + b"WXYZ"
    return [
        (f"near/{cid}", "near", rule, data)
        for cid, rule, data in [
            (
                "2of",
                'rule r { strings: $a = "ABCD" $b = "WXYZ" condition: 2 of ($a, $b) }',
                far,
            ),
            # no match: one pattern's grams in two far apart chunks
            (
                "apart",
                "rule r { strings: $a = { 41 42 43 44 [0-8] 57 58 59 5A } condition: $a }",
                far,
            ),
            (
                "size",
                'rule r { strings: $a = "WXYZ" condition: filesize == 1 or $a }',
                b"X",
            ),
            (
                "not",
                'rule r { strings: $a = "ABCDE" condition: not $a }',
                b"ABCDxBCDE",
            ),
            (
                "zero",
                'rule r { strings: $a = "ABCDE" condition: #a == 0 }',
                b"ABCDxBCDE",
            ),
            (
                "math",
                'import "math" rule r { strings: $a = "WXYZ" condition: math.entropy(0, filesize) == 0.0 or $a }',
                bytes(32),
            ),
            (
                "ok",
                'rule r { strings: $a = "WXYZ" $b = "OK" condition: 1 of them }',
                b"OK",
            ),
        ]
    ]


# ---- values of a module field ------------------------------------------------


def named_cases():
    """Rules on the values of one PE file, each true for it. The cuts of the
    certificate's subject take in every place where the text that YARA-X
    prints is not what the file holds."""
    data = signed_pe.pe_file()
    subject, serial = signed_pe.SUBJECT, signed_pe.SERIAL
    lower = "".join(c.lower() for c in subject)
    conditions = [
        f'pe.signatures[0].subject {op} "{_esc(text[i : i + n].encode())}"'
        for op, text in (("contains", subject), ("icontains", lower))
        for n in (3, 5, 8, 13, 21, 34)
        for i in range(len(text) - n + 1)
    ]
    conditions += [
        f'pe.signatures[0].subject == "{_esc(subject.encode())}"',
        f'"{_esc(lower.encode())}" iequals pe.signatures[0].subject',
        'pe.signatures[0].subject startswith "/C=US/O=Foo Bar Ltd"',
        'pe.signatures[0].subject iendswith " tools"',
        'for any s in pe.signatures : (s.issuer endswith "/CN=Example Root CA")',
        f'pe.signatures[0].serial == "{serial}"',
        f'"{serial.upper()}" iequals pe.signatures[0].certificates[0].serial',
        'for any c in pe.signatures[0].signer_info.chain : (c.serial contains "a2:b3:c4")',
        'pe.signatures[0].serial contains "1:a2:b3:c"',
        'pe.imports("KERNEL32.DLL", "createremotethread")',
        'pe.imports("kernel32.dll", "OrderBook")',
        'pe.imports(pe.IMPORT_ANY, "kernel32.dll", "CreateRemoteThread")',
        'pe.imports("kernel32.dll") == 2',
        "pe.imports(/kernel32.dll/i, /Create/) > 0",
        # Imported by number: these names are not in the file.
        'pe.imports("ws2_32.dll", "send")',
        'pe.imports("plain.dll", "ord7")',
        'pe.imports("plain.dll", 7) and pe.imports("WS2_32.dll", 19)',
        'pe.exports("reflectiveloader")',
        'pe.dll_name == "Stage-2.dll" and pe.dll_name icontains "STAGE"',
        r'pe.pdb_path contains "Kit \xff\\Rel" and pe.pdb_path icontains "KIT \xff\\REL"',
        'pe.pdb_path iendswith "KIT.PDB"',
        'pe.sections[0].name == ".boxed" and pe.sections[0].full_name == ".boxed"',
        'pe.section_index(".boxed") == 0',
        r'pe.resources[0].type_string == "L\x00O\x00A\x00D\x00E\x00R\x00"',
        r'for any r in pe.resources : (r.name_string startswith "f\x00i\x00")',
        'pe.version_info["CompanyName"] endswith "tz Kiosk Ltd"',
        # What was no UTF-16 in the file is U+FFFD in the value.
        r'for any k, v in pe.version_info : (v == "G\xc3\xb6rli\xef\xbf\xbdtz Kiosk Ltd")',
        r'pe.version_info["CompanyName"] icontains "TZ \xe2\x84\xaaIOSK"',
        'for any v in pe.version_info_list : (v.value == "a/b=c#d")',
        "uint32(0x3c) == 0x40 and uint32be(0x40) == 0x50450000",
        "uint32(0x200) == 0x72430000 and int32be(0x204) == 0x65617465",
        "uint64(0x204) == 0x6f6d655265746165",
        "for any i in (0..16) : (uint32(0x200 + i) == 0x65746165)",
    ]
    return [
        (
            f"named/{i}",
            "module",
            f'import "pe" rule r {{ condition: {condition} }}',
            data,
        )
        for i, condition in enumerate(conditions)
    ]


# ---- values of the whole file ------------------------------------------------


def fact_cases():
    """Rules that compare a hash of the file, or of its imports, with a text,
    each with every file it is true for: some have the value, some match by
    the rest of the rule."""
    pe, one, two = signed_pe.pe_file(), b"one AAAA BBBB", b"two AAAA"

    def text(name, data):
        found = getattr(hashlib, name)(data, usedforsecurity=False)
        return f'"{found.hexdigest()}"'

    def has(name, data):
        return f"hash.{name}(0, filesize) == {text(name, data)}"

    imports = text("md5", signed_pe.IMPORTS)
    imphash = f"pe.imphash() == {imports}"
    conditions = [
        (condition, [data])
        for name in ("md5", "sha1", "sha256")
        for data in (pe, one, b"")
        for condition in (
            has(name, data),
            f"{text(name, data)} == hash.{name}(0, filesize)",
            f"hash.{name}(0, filesize) iequals {text(name, data).upper()}",
        )
    ]
    conditions += [
        (imphash, [pe]),
        (f"{imports.upper()} iequals pe.imphash()", [pe]),
        (f"$_a or {imphash}", [pe, one, two]),
        (f"$_a and {has('md5', one)}", [one]),
        (f"{has('md5', one)} or {has('sha1', two)}", [one, two]),
        (f"filesize < 20 and ($_b or {has('md5', two)})", [one, two]),
        (f"filesize > 20 and ($_b or {imphash})", [pe]),
        ("uint16(0) == 0x5a4d and filesize < 500KB"
         f" and ({imphash} or 2 of them)", [pe]),
        # As many of the others have to hold as before.
        (f"2 of ($_a, $_b, {has('md5', two)}, {imphash})", [one, two]),
        (f"3 of ({has('sha1', one)}, {has('md5', one)}, $_a, $_b)", [one]),
        (f"2 of ({imphash}, filesize > 20, $_a)", [pe]),
        (f"any of ({has('md5', b'')}, {imphash})", [pe, b""]),
        (f"for any n in (1..2) : ({imphash} and n == 2)", [pe]),
        (f"for all n in (0..#_a) : ({imphash})", [pe]),
        (f"with h = hash.md5(0, filesize) : (h == {text('md5', one)})", [one]),
        # Not true, and that says nothing of the value.
        (f"$_a and not {has('md5', one)}", [two]),
        (f"({has('md5', one)} and $_b) or ($_a and not {has('md5', one)})",
         [one, two]),
        # Of a part of the file, or of a text.
        (f"hash.md5(0, 3) == {text('md5', b'one')}", [one]),
        (f"hash.sha1(4, filesize - 4) == {text('sha1', b'AAAA')}", [two]),
        (f'$_b and hash.sha256("x") == {text("sha256", b"x")}', [one]),
    ]  # fmt: skip
    # Their names let a rule leave them unused.
    strings = 'strings: $_a = "AAAA" $_b = "BBBB" condition:'
    sources = [
        (f"rule r {{ {strings} {c} }}", files) for c, files in conditions
    ]
    sources += [
        (
            f"private global rule g {{ {strings} $_b or {imphash} or $_a }}"
            f" rule r {{ condition: {has('md5', one)} or filesize > 20 }}",
            [pe, one],
        ),
        (
            f"private global rule g {{ condition: {has('sha256', two)} }}"
            f" rule r {{ {strings} $_a and not $_b }}",
            [two],
        ),
        (
            f"private rule p {{ {strings} $_b or {has('md5', two)} }}"
            f" private rule q {{ {strings} p and $_a and #_b < 9 }}"
            f" rule r {{ condition: q or {imphash} }}",
            [pe, one, two],
        ),
        (
            f"rule other {{ condition: {has('md5', one)} }}"
            f" rule r {{ condition: other or {has('md5', two)} }}",
            [one, two],
        ),
    ]
    return [
        (f"fact/{i}", "fact", f'import "hash" import "pe" {source}', data)
        for i, (source, files) in enumerate(sources)
        for data in files
    ]
