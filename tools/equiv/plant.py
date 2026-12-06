"""Planted positives: files built to match a rule that matches nothing in
the corpus, so the rule's query still gets checked against a real match.

A rule's strings are read from their source text (yx2ursa --explain passes
it through from YARA-X's parser) and one instance of each is written out.
Nothing here has to be right: every file is kept only if YARA-X, compiled
from the rule file on its own, reports the rule on it. A rule whose
condition these guesses cannot satisfy (a module call, a hash, a string
that must be absent) is reported as not built, with what was tried.

Each rule gets up to three placements: its bytes alone (a short file), at
offset 0 of a longer file, and at the end of one.
"""

import base64
import random
import re
import warnings

try:
    import re._parser as sre  # ty: ignore[unresolved-import]
except ImportError:  # Python 3.10
    import sre_parse as sre

from check import matching

PLACEMENTS = ("short", "start", "end")

# Between two strings: no letter or digit on either side, so `fullword`
# holds for ascii and wide strings alike.
SEP = b"\xff\x00\xff"

MZ = b"MZ"


def _pe(magic, subsystem):
    """The least that passes `uint32(uint32(0x3C)) == 0x00004550`, with
    the two optional header fields that driver rules look at."""
    head = MZ + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00"
    head += b"\x4c\x01" + bytes(18) + magic.to_bytes(2, "little")
    head += bytes(0x5C - 0x1A) + subsystem.to_bytes(2, "little")
    return head + bytes(2)


def _pe_entry(gap=0):
    """A PE32 header with one section, whose entry point is `gap` bytes
    past the header: what follows it is `at pe.entry_point`."""

    def u16(v):
        return v.to_bytes(2, "little")

    def u32(v):
        return v.to_bytes(4, "little")

    coff = u16(0x14C) + u16(1) + bytes(12) + u16(0xE0) + u16(0x102)
    optional = (
        u16(0x10B)
        + bytes(14)
        + u32(0x1000 + gap)  # entry point
        + bytes(8)
        + u32(0x400000)  # image base
        + u32(0x1000)  # section alignment
        + u32(0x200)  # file alignment
        + bytes(16)
        + u32(0x200000)  # size of image
        + u32(0x200)  # size of headers
        + bytes(4)
        + u16(2)  # subsystem
        + bytes(22)
        + u32(16)  # data directories, all empty
        + bytes(128)
    )
    section = (
        b".text\x00\x00\x00"
        + u32(0x100000)
        + u32(0x1000)  # virtual address
        + u32(0x100000)  # raw size
        + u32(0x200)  # raw offset
        + bytes(12)
        + u32(0x60000020)
    )
    head = MZ + bytes(0x3A) + u32(0x40) + b"PE\x00\x00"
    head += coff + optional + section
    return head + bytes(0x200 - len(head))


PE_ENTRY = _pe_entry()
ELF = b"\x7fELF\x01\x01\x01" + bytes(9)
HEADS = (
    b"",
    MZ,
    _pe(0x10B, 2),
    _pe(0x20B, 1),
    _pe(0x10B, 1),
    _pe(0x20B, 2),
    ELF,
    PE_ENTRY,
)


_MAGIC = re.compile(
    r"\buint(8|16|32)(be)?\s*\(\s*0\s*\)\s*==\s*(0x[0-9a-fA-F]+|\d+)"
)


def magics(src, limit=8):
    """File magics a rule file asks for (`uint16(0) == 0xcfd0` and the
    like), as the bytes to put at offset 0."""
    out = []
    for bits, be, value in _MAGIC.findall(src):
        try:
            head = int(value, 0).to_bytes(
                int(bits) // 8, "big" if be else "little"
            )
        except OverflowError:
            continue
        if head not in out and head not in HEADS:
            out.append(head)
    return out[:limit]


class CannotBuild(ValueError):
    pass


# ---- one instance of a pattern --------------------------------------------

_ESC = {"n": 10, "t": 9, "r": 13, "\\": 0x5C, '"': 0x22}


def _text_value(src, start):
    """The bytes of the quoted string at src[start], and where it ends."""
    out = bytearray()
    i = start + 1
    while i < len(src):
        ch = src[i]
        if ch == '"':
            return bytes(out), i + 1
        if ch == "\\":
            nxt = src[i + 1]
            if nxt == "x":
                out.append(int(src[i + 2 : i + 4], 16))
                i += 4
                continue
            if nxt not in _ESC:
                raise CannotBuild(f"unknown escape \\{nxt}")
            out.append(_ESC[nxt])
            i += 2
            continue
        out += ch.encode("utf-8", "surrogateescape")
        i += 1
    raise CannotBuild("unterminated string")


def _wide(data):
    return b"".join(bytes([b, 0]) for b in data)


def _b64(data):
    # with its padding: YARA-X takes the string followed by zero bits
    return base64.b64encode(data)


def _text_instance(value, modifiers):
    words = set(re.findall(r"[a-z0-9]+", modifiers))
    if "wide" in words and "ascii" not in words:
        value = _wide(value)
    if "base64" in words or "base64wide" in words:
        value = _b64(value)
        return value if "base64" in words else _wide(value)
    m = re.search(r"xor\s*\(\s*(0x[0-9a-fA-F]+|\d+)", modifiers)
    if m:
        key = int(m.group(1), 0)
        value = bytes(b ^ key for b in value)
    return value


_HEX_TOKEN = re.compile(
    r"\s*(?:(\[\s*(\d*)\s*(-?)\s*(\d*)\s*\])|([()|])|(~?)([0-9a-fA-F?]{2}))"
)
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)


def _hex_byte(negated, pair):
    hi, lo = pair
    if negated:
        if "?" not in pair:
            return int(pair, 16) ^ 0xFF
        # one nibble is fixed and must differ
        hi = "4" if hi == "?" else f"{int(hi, 16) ^ 0xF:x}"
        lo = "1" if lo == "?" else f"{int(lo, 16) ^ 0xF:x}"
        return int(hi + lo, 16)
    return int(("4" if hi == "?" else hi) + ("1" if lo == "?" else lo), 16)


def _hex_instance(body):
    """One byte string a hex pattern accepts: wildcards filled in, the
    shortest jump, the first alternative."""
    body = _COMMENT.sub(" ", body)
    pos = 0
    tokens = []
    while body[pos:].strip():
        m = _HEX_TOKEN.match(body, pos)
        if not m:
            raise CannotBuild(
                f"hex string not understood at {body[pos:][:20]!r}"
            )
        tokens.append(m)
        pos = m.end()
    i = 0

    def sequence():
        nonlocal i
        out = bytearray()
        while i < len(tokens):
            jump, low, _dash, _high, punct, negated, pair = tokens[i].groups()
            if jump:
                out += b"A" * int(low or 0)
            elif punct == "(":
                i += 1
                first = sequence()
                while i < len(tokens) and tokens[i].group(5) == "|":
                    i += 1
                    sequence()
                if i >= len(tokens) or tokens[i].group(5) != ")":
                    raise CannotBuild("unbalanced ( in hex string")
                out += first
            elif punct:
                return bytes(out)  # | or ): the caller deals with it
            else:
                out.append(_hex_byte(bool(negated), pair))
            i += 1
        return bytes(out)

    out = sequence()
    if i != len(tokens):
        raise CannotBuild("unbalanced ) in hex string")
    return out


_PICK = b"aA0 _-./:" + bytes(range(256))


def _class_bytes(items):
    allowed = set()
    negate = False
    for op, arg in items:
        if op is sre.NEGATE:
            negate = True
        elif op is sre.LITERAL:
            allowed.add(arg)
        elif op is sre.RANGE:
            allowed.update(range(arg[0], arg[1] + 1))
        elif op is sre.CATEGORY:
            allowed.update(_category(arg))
        else:
            raise CannotBuild(f"regex class item {op}")
    if negate:
        allowed = set(range(256)) - allowed
    return allowed


def _category(cat):
    name = str(cat).rsplit("_", 1)[-1].lower()
    base = {
        "digit": set(b"0123456789"),
        "space": set(b" \t\n\r\x0b\x0c"),
        "word": set(
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
        ),
    }.get(name)
    if base is None:
        raise CannotBuild(f"regex category {cat}")
    return set(range(256)) - base if "NOT" in str(cat) else base


def _one_of(allowed):
    for b in _PICK:
        if b in allowed:
            return bytes([b])
    raise CannotBuild("empty regex class")


def _regex_walk(nodes):
    out = bytearray()
    for op, arg in nodes:
        if op is sre.LITERAL:
            if arg > 255:
                raise CannotBuild("non-byte literal in regex")
            out.append(arg)
        elif op is sre.NOT_LITERAL:
            out += _one_of(set(range(256)) - {arg})
        elif op is sre.ANY:
            out += b"a"
        elif op is sre.IN:
            out += _one_of(_class_bytes(arg))
        elif op is sre.CATEGORY:
            out += _one_of(_category(arg))
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
            out += _regex_walk(arg[2]) * arg[0]
        elif op is sre.SUBPATTERN:
            out += _regex_walk(arg[3])
        elif op is sre.BRANCH:
            out += _regex_walk(arg[1][0])
        elif op is sre.AT:
            pass  # anchors and \b: YARA-X has the last word
        else:
            raise CannotBuild(f"regex construct {op}")
    return bytes(out)


def _regex_instance(body):
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = sre.parse(body.encode("utf-8", "surrogateescape"))
    except Exception as e:
        raise CannotBuild(f"regex not understood: {e}") from None
    return _regex_walk(tree)


def instance(src):
    """Bytes that one pattern (`$a = ... modifiers`, as written in the
    rule) matches. Raises CannotBuild when the text is not understood."""
    rest = src.strip()
    if not rest.startswith("{"):  # a hex string comes without its name
        eq = rest.find("=")
        if eq < 0:
            raise CannotBuild("no = in pattern")
        rest = rest[eq + 1 :].lstrip()
    try:
        if rest.startswith('"'):
            value, end = _text_value(rest, 0)
            return _text_instance(value, rest[end:])
        if rest.startswith("{"):
            return _hex_instance(rest[1 : rest.rindex("}")])
        if rest.startswith("/"):
            end = rest.rindex("/")
            words = set(re.findall(r"[a-z0-9]+", rest[end + 1 :]))
            value = _regex_instance(rest[1:end])
            wide = "wide" in words and "ascii" not in words
            return _wide(value) if wide else value
    except CannotBuild:
        raise
    except (ValueError, IndexError) as e:
        raise CannotBuild(f"pattern not understood: {e}") from None
    raise CannotBuild("pattern is not a text, hex or regex string")


# ---- files for one rule ---------------------------------------------------


def _filler(seed, n):
    return random.Random(seed).randbytes(n)


def _bodies(own, helpers):
    """Guesses at bytes that satisfy the rule's strings, best first."""
    for n in (1, 3, 12):
        if own or n == 1:
            times = "" if n == 1 else f" x{n}"
            yield "all strings" + times, SEP.join(own * n)
            if helpers:
                yield (
                    "with the global and private rules" + times,
                    SEP.join(own * n + helpers),
                )
    if 1 < len(own) <= 16:
        for skip in range(len(own)):
            rest = own[:skip] + own[skip + 1 :]
            yield f"without string {skip}", SEP.join(rest)


def build(ident, compiled, own_sources, helper_sources=(), seed=0, heads=()):
    """Planted files for rule `ident` of the compiled rule file.

    own_sources are the rule's patterns as written, helper_sources those
    of the global and private rules of the same file, heads more file
    magics to try besides the usual ones. Returns
    ({placement: bytes}, note): the placements YARA-X confirmed, and why
    the rest (or all of them) are missing.
    """

    def instances(sources):
        out = []
        for s in sources:
            try:
                data = instance(s)
            except CannotBuild as e:
                skipped.append(str(e))
                continue
            if data:
                out.append(data)
        return out

    skipped = []
    own = instances(own_sources)
    helpers = instances(helper_sources)

    def hit(data):
        try:
            return ident in matching(compiled, data)
        except Exception:
            return False

    core = head = None
    tried = 0
    for how, body in _bodies(own, helpers):
        for h in (*HEADS, *heads):
            tried += 1
            # after PE_ENTRY the strings start right at the entry point
            sep = SEP if h and body and h is not PE_ENTRY else b""
            data = h + sep + body
            if hit(data):
                core, head, note = data, h, how
                break
        if core is not None:
            break
    if core is None:
        why = f"YARA-X matched none of {tried} guesses"
        if skipped:
            why += f"; {len(skipped)} strings not built ({skipped[0]})"
        return {}, why

    out = {"short": core}
    for pad in (4096, 64):
        fill = _filler(seed, pad)
        if "start" not in out and hit(core + fill):
            out["start"] = core + fill
        if "end" not in out:
            # a file-type check wants its magic at offset 0 all the same
            rest = core[len(head) :]
            moved = _pe_entry(pad) if head is PE_ENTRY else head
            for data in (fill + core, head + fill + rest, moved + fill + rest):
                if hit(data):
                    out["end"] = data
                    break
    missing = [p for p in PLACEMENTS if p not in out]
    if missing:
        note += "; YARA-X does not match at: " + ", ".join(missing)
    return out, note
