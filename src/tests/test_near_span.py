"""yx2ursa's `near` span against the matches YARA-X really reports.

A match longer than its span can cross two chunk cuts, and then the index
misses the file. So every match YARA-X reports must fit the span yx2ursa
gave its pattern, and a pattern it can't bound must get no span at all.
"""

import base64
import importlib
import os
import random
from typing import Any

import pytest
import yara_x

yx2ursa: Any
if os.environ.get("MQUERY_REQUIRE_YX2URSA"):
    # In the test image the wheel is built in: missing means broken.
    yx2ursa = importlib.import_module("yx2ursa")
else:
    yx2ursa = pytest.importorskip("yx2ursa")

# A window big enough that every finite length comes out as a span.
ANY = 1 << 20


def rule(decl):
    return f"rule r {{ strings: $a = {decl} condition: $a }}"


def spans(q):
    if isinstance(q, dict):
        own = [q["span"]] if "near" in q else []
        return own + [s for v in q.values() for s in spans(v)]
    if isinstance(q, list):
        return [s for v in q for s in spans(v)]
    return []


def span(decl, relaxed=False):
    """The span yx2ursa gives the pattern, None for none."""

    def found(window):
        out = yx2ursa.translate(
            rule(decl), relaxed, filesize=False, near=window
        )
        return spans(out["rules"][0].get("ir"))

    wide_open = found(ANY)
    assert len(wide_open) <= 1, decl
    n = wide_open[0] if wide_open else None
    # The real window keeps a span only if it fits.
    fits = n is not None and n <= yx2ursa.NEAR_SPAN
    assert found(yx2ursa.NEAR_SPAN) == ([n] if fits else []), decl
    return n


def longest(decl, data, relaxed=False):
    """The longest match YARA-X reports in any of `data`, None when it
    rejects the rule."""
    compiler = yara_x.Compiler(relaxed_re_syntax=relaxed)
    try:
        compiler.add_source(rule(decl))
    except yara_x.CompileError:
        return None
    scanner = yara_x.Scanner(compiler.build())
    best = 0
    for d in data:
        scanner.max_matches_per_pattern(len(d) + 2)
        for r in scanner.scan(d).matching_rules:
            for p in r.patterns:
                best = max([best] + [m.length for m in p.matches])
    return best


def wide(b):
    return bytes(x for c in b for x in (c, 0))


def b64(text, alphabet=None):
    """`text` base64-encoded at all three alignments, with neighbours."""
    out = []
    for pad in (b"", b"x", b"xy"):
        enc = base64.b64encode(pad + text + b"zw")
        if alphabet:
            std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            enc = enc.translate(bytes.maketrans(std, alphabet))
        out.append(enc)
    return out


ALPHABET = b"!@#$%^&*(){}[].,|ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstu"

# (declaration, data holding the longest match, span, relaxed). Each data
# set reaches the span, so a span one byte short fails.
CASES = [
    ('"abcdef"', [b"abcdef"], 6, False),
    ('"abcdef" nocase', [b"AbCdEf"], 6, False),
    ('"abcdef" wide', [wide(b"abcdef")], 12, False),
    ('"abcdef" ascii wide', [b"abcdef", wide(b"abcdef")], 12, False),
    ('"abcdef" xor', [bytes(c ^ 0x5A for c in b"abcdef")], 6, False),
    (
        '"abcdef" wide xor(1-3)',
        [bytes(c ^ 2 for c in wide(b"abcdef"))],
        12,
        False,
    ),
    ('"abc\\xe9\\x00f" fullword', [b"-abc\xe9\x00f-"], 6, False),
    ('"abcdef" base64', b64(b"abcdef"), 8, False),
    ('"abcdef" base64wide', [wide(e) for e in b64(b"abcdef")], 16, False),
    (
        '"abcdef" base64 base64wide',
        b64(b"abcdef") + [wide(e) for e in b64(b"abcdef")],
        16,
        False,
    ),
    (
        f'"abcdef" base64("{ALPHABET.decode()}")',
        b64(b"abcdef", ALPHABET),
        8,
        False,
    ),
    ("{ 41 42 43 44 45 46 }", [b"ABCDEF"], 6, False),
    ("{ 41 42 43 [2-5] 44 45 46 }", [b"ABCxxDEF", b"ABCxxxxxDEF"], 11, False),
    (
        "{ 41 42 43 [3] 44 45 46 [0-2] 47 48 49 }",
        [b"ABC---DEF--GHI"],
        14,
        False,
    ),
    (
        "{ 41 42 43 ( 44 45 | 46 [1-3] 47 48 ) 4? ~00 }",
        [b"ABCDEA\x00", b"ABCF---GHO\x01"],
        11,
        False,
    ),
    (
        "{ 41 42 43 ( 44 ( 45 | 46 47 [2] 48 ) | 49 ) 4A }",
        [b"ABCDFG--HJ"],
        10,
        False,
    ),
    ("/abcdef/", [b"abcdef"], 6, False),
    ("/abcdef/i", [b"ABCdef"], 6, False),
    ("/abcdef/ nocase", [b"aBCdeF"], 6, False),
    ("/abc[0-9]{2,4}def/", [b"abc1234def"], 10, False),
    ("/abc(de|fghij|k)lm/", [b"abcdelm", b"abcfghijlm"], 10, False),
    ("/abcd(ef)?/", [b"abcdef"], 6, False),
    ("/abcd{,3}e/", [b"abcddde"], 7, False),
    ("/abcd{2,4}?e/", [b"abcdddde"], 8, False),
    ("/abc.{1,3}def/", [b"abc\n\n\ndef", b"abc\xff\x00-def"], 9, False),
    ("/abc.{1,3}def/s", [b"abc\n\n\ndef"], 9, False),
    ("/abc[d-f]{2}/ wide", [wide(b"abcef")], 10, False),
    ("/abc[d-f]{2}/ ascii wide", [b"abcef", wide(b"abcef")], 10, False),
    ("/abc[d-f]{2}/ nocase ascii wide", [wide(b"AbCEf")], 10, False),
    ("/abcé{2}/", ["abcéé".encode()], 7, False),
    ("/abc\\xe9{2}/", [b"abc\xe9\xe9"], 5, False),
    ("/abc(é|\\xe9x)/ wide", [wide("abcé".encode())], 10, False),
    ("/abc\\<d\\>/", [b"abc<d>"], 6, False),
    ("/\\babcd\\b/", [b" abcd "], 4, False),
    ("/^abcd$/", [b"abcd"], 4, False),
    ("/abcd[^x]{0,300}e/", [b"abcd" + b"y" * 300 + b"e"], 305, False),
    ("/abc{2,3/", [b"abc{2,3"], 7, True),
    ("/abc\\qd/", [b"abcqd"], 5, True),
]

# Unbounded, or not bounded by the translator: file level only.
NO_SPAN = [
    ("{ 41 42 43 44 [-] 45 46 47 }", [b"ABCD" + b"-" * 500 + b"EFG"], False),
    ("{ 41 42 43 44 [10-] 45 46 47 }", [b"ABCD" + b"-" * 500 + b"EFG"], False),
    ("/abcd\\w+/", [b"abcd" + b"w" * 500], False),
    ("/abcd.*e/s", [b"abcd" + b"\n" * 500 + b"e"], False),
    ("/abcd(?i)ef/", [b"abcdEF"], False),
]


@pytest.mark.parametrize("decl,data,expected,relaxed", CASES)
def test_longest_match_fits_the_span(decl, data, expected, relaxed):
    assert span(decl, relaxed) == expected
    assert longest(decl, data, relaxed) == expected


@pytest.mark.parametrize("decl,data,relaxed", NO_SPAN)
def test_pattern_without_a_bound_gets_no_span(decl, data, relaxed):
    assert span(decl, relaxed) is None
    assert longest(decl, data, relaxed) is not None


# Seeded fuzz over a small grammar. A node is (source, pick, most): pick(rng,
# top) gives a string of its language, the longest one when `top`; `most`
# is that length, None when unbounded. Atoms are (source, byte choices).
ATOMS = [
    ("a", [b"a"]),
    ("Z", [b"Z"]),
    ("7", [b"7"]),
    ("é", ["é".encode()]),
    ("\\xe9", [b"\xe9"]),
    ("\\.", [b"."]),
    ("\\<", [b"<"]),
    (".", [b"x", b"\xff", b"\n"]),
    ("[a-c]", [b"a", b"c"]),
    ("[^a]", [b"b", b"\x00", b"\n"]),
    ("\\d", [b"0", b"9"]),
    ("\\w", [b"_", b"Q"]),
    ("\\s", [b" ", b"\t"]),
]
RELAXED_ATOMS = [("\\q", [b"q"]), ("\\R", [b"R"])]


def atom(src, choices):
    return src, lambda r, _: r.choice(choices), max(map(len, choices))


def repeat(src, node, lo, hi, extra):
    """`node` lo to hi times (hi None: unbounded, `extra` more in the
    longest string)."""

    def pick(r, top):
        n = (
            (hi if top else r.randint(lo, hi))
            if hi is not None
            else lo + extra
        )
        return b"".join(node[1](r, top) for _ in range(n))

    most = node[2]
    if hi == 0 or most == 0:
        most = 0
    elif hi is None or most is None:
        most = None
    else:
        most *= hi
    return src, pick, most


def either(src, subs):
    def pick(r, top):
        if top:
            return max((s[1](r, top) for s in subs), key=len)
        return r.choice(subs)[1](r, top)

    lengths = [s[2] for s in subs]
    return src, pick, None if None in lengths else max(lengths)


def chain(src, parts):
    lengths = [p[2] for p in parts]
    return (
        src,
        lambda r, top: b"".join(p[1](r, top) for p in parts),
        None if None in lengths else sum(lengths),
    )


def regex_node(rng, depth, relaxed, lazy):
    roll = rng.random()
    if depth > 2 or roll < 0.4:
        return atom(*rng.choice(ATOMS + (RELAXED_ATOMS if relaxed else [])))
    if roll < 0.65:
        sub = regex_node(rng, depth + 1, relaxed, lazy)
        lo = rng.randint(0, 3)
        hi = rng.choice([lo, lo + 1, lo + 4, None])
        if hi is None:
            form = rng.choice(["*", "+", f"{{{lo},}}"])
            lo = {"*": 0, "+": 1}.get(form, lo)
        elif hi == lo:
            form = f"{{{lo}}}"
        else:
            form = rng.choice([f"{{{lo},{hi}}}", f"{{,{hi}}}"])
            lo = 0 if form.startswith("{,") else lo
        return repeat(f"(?:{sub[0]}){form}{lazy}", sub, lo, hi, 3)
    if roll < 0.85:
        subs = [
            regex_node(rng, depth + 1, relaxed, lazy)
            for _ in range(rng.randint(2, 4))
        ]
        return either("(" + "|".join(s[0] for s in subs) + ")", subs)
    parts = [
        regex_node(rng, depth + 1, relaxed, lazy)
        for _ in range(rng.randint(2, 4))
    ]
    return chain("".join(p[0] for p in parts), parts)


def hex_node(rng, depth):
    roll = rng.random()
    if depth > 1 or roll < 0.6:
        b = rng.randrange(256)
        return atom(
            *rng.choice(
                [
                    (f"{b:02X}", [bytes([b])]),
                    (f"{b >> 4:X}?", [bytes([b & 0xF0]), bytes([b | 0x0F])]),
                    ("??", [b"\x00", b"\xff"]),
                    (f"~{b:02X}", [bytes([b ^ 1]), bytes([b ^ 0x80])]),
                ]
            )
        )
    if roll < 0.8 and depth == 0:
        # A jump, then a byte: a hex string can't end in one.
        lo = rng.randint(1, 4)
        hi = rng.choice([lo, lo + 3, None])
        token = f"[{lo}]" if hi == lo else f"[{lo}-{'' if hi is None else hi}]"
        jump = repeat(token, atom("??", [b"-"]), lo, hi, 5)
        return chain(f"{token} 41", [jump, atom("", [b"A"])])
    subs = [hex_node(rng, depth + 1) for _ in range(rng.randint(2, 3))]
    return either("( " + " | ".join(s[0] for s in subs) + " )", subs)


def fuzz_case(rng, i):
    """(declaration, node, relaxed, nocase, wide), with a fixed literal
    in each pattern so that it has a query to put in a near node."""
    if i % 4 == 3:
        parts = [atom("51 5A 58", [b"QZX"])]
        parts += [hex_node(rng, 0) for _ in range(rng.randint(1, 4))]
        node = chain(" ".join(p[0] for p in parts), parts)
        return f"{{ {node[0]} }}", node, False, False, False
    relaxed = rng.random() < 0.2
    # YARA-X refuses greedy and lazy repeats in one regex.
    lazy = rng.choice(["", "", "", "?"])
    parts = [
        regex_node(rng, 0, relaxed, lazy) for _ in range(rng.randint(1, 4))
    ]
    parts.insert(rng.randint(0, len(parts)), atom("qzxw", [b"qzxw"]))
    node = chain("".join(p[0] for p in parts), parts)
    flags = rng.choice(["", "i", "s", "is"])
    mods = rng.choice(["", " nocase", " wide", " ascii wide", " nocase wide"])
    nocase = "i" in flags or "nocase" in mods
    return f"/{node[0]}/{flags}{mods}", node, relaxed, nocase, "wide" in mods


def flip_case(rng, b):
    return bytes(
        c ^ 0x20
        if chr(c).isascii() and chr(c).isalpha() and rng.random() < 0.5
        else c
        for c in b
    )


def test_seeded_fuzz_never_matches_past_the_span():
    rng = random.Random(0x6E656172)
    stats = dict.fromkeys(["spanned", "tight", "unbounded", "rejected"], 0)
    for i in range(4000):
        decl, (_, pick, most), relaxed, nocase, is_wide = fuzz_case(rng, i)
        n = span(decl, relaxed)
        if most is None:
            stats["unbounded"] += 1
            assert n is None, decl
        samples = [pick(rng, True)] + [pick(rng, False) for _ in range(3)]
        samples.append(b"--".join(samples))
        if nocase:
            samples += [flip_case(rng, s) for s in samples]
        if is_wide:
            samples += [wide(s) for s in samples]
        got = longest(decl, samples, relaxed)
        if got is None:
            stats["rejected"] += 1
        elif n is not None:
            stats["spanned"] += 1
            stats["tight"] += got == n
            assert got <= n, (decl, n, got)
    print(stats)
