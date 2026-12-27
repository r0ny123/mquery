"""Why YARA-X calls a pattern or a loop slow, in plain words, and a
faster rewrite where one keeps exactly the same files matching.

YARA-X finds patterns with a quick pre-search for short fixed pieces of
them (atoms), and checks the whole pattern only where an atom is found.
A pattern whose atoms are short or made of bytes every file is full of
is checked almost everywhere. That is what its "slow pattern" means, and
what the reasons here spell out for one pattern at a time.
"""

import re
from typing import List, Optional, Tuple, Union

import yara_x

# Bump when the reasons or the rewrites change: verdicts stored with an
# older one get their explanations again, once.
VERSION = 2

SLOW_PATTERN = ("E018", "slow_pattern")
SLOW_LOOP = "potentially_slow_loop"
# Not a YARA-X diagnostic: the code of the xor warning made by costly_xor.
COSTLY_XOR = "costly_xor"
# An xor range of at least this many keys is a costly search.
XOR_KEYS = 64

# Bytes most files are full of: zero and FF fill, NOP and INT3 padding,
# spaces.
COMMON_BYTES = {"00", "FF", "90", "CC", "20"}
# A jump this long or longer makes every hit search far ahead.
LONG_JUMP = 1000

_HEX_TOKEN = re.compile(r"\[[^\]]*\]|[()|]|~?[0-9A-Fa-f?]{2}")
_HEX_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_JUMP = re.compile(r"\[\s*(\d*)\s*(?:-\s*(\d*)\s*)?\]")
# A rewrite longer than this is no help to read, and is not offered.
MAX_REWRITE = 512
_QUANTIFIER = re.compile(r"[*+?]|\{(\d*)(?:(,)(\d*))?\}")
_MODIFIERS = ("nocase", "wide", "xor", "base64wide", "base64")


def explain(
    source: Union[str, bytes], code: str, start: int, end: int
) -> Optional[str]:
    """Reason, and a rewrite when there is one, for YARA-X's slow pattern
    or slow loop diagnostic at the byte span [start, end) of `source`
    (text, or its UTF-8 bytes)."""
    raw = source if isinstance(source, bytes) else source.encode("utf-8")
    text = raw[start:end].decode("utf-8", "replace")
    if code == SLOW_LOOP:
        return _loop(text)
    if code not in SLOW_PATTERN:
        return None
    decl = re.match(r"(\$\w*)\s*=\s*", text)
    name = decl.group(1) if decl else None
    body = text[decl.end() :] if decl else text
    if body.startswith("{"):
        return _hex(body)
    if body.startswith('"'):
        return _text(body)
    if body.startswith("/") and name is not None:
        rest = raw[end:].decode("utf-8", "replace")
        return _regex(name, body, _presence_only(rest))
    return None


def _loop(text: str) -> str:
    if "filesize" in text:
        what = "every byte of the file"
    elif "#" in text:
        what = f"every match of ${text.split('#', 1)[1].split(')')[0]}"
    else:
        what = "every value in a range that can be very large"
    return (
        f"This loop runs once for {what}, so on big files or with a "
        "pattern that matches often it runs many thousands of times. "
        "Narrow the range, or test the offsets with `in` or `at`."
    )


def _shown(run: List[str]) -> str:
    return " ".join(run[:8]) + (" ..." if len(run) > 8 else "")


def _hex(body: str) -> str:
    longest: List[str] = []
    run: List[str] = []
    jumps = []
    for token in _HEX_TOKEN.findall(_HEX_COMMENT.sub(" ", body)):
        if re.fullmatch(r"[0-9A-Fa-f]{2}", token):
            run.append(token.upper())
            if len(run) > len(longest):
                longest = list(run)
            continue
        run = []
        jump = _JUMP.fullmatch(token)
        if jump and "-" in token:
            high = jump.group(2)
            if not high or int(high) >= LONG_JUMP:
                jumps.append(token)
    if not longest:
        why = "It has no fixed byte at all"
    elif set(longest) <= COMMON_BYTES:
        why = (
            f"Its fixed bytes ({_shown(longest)}) are ones most files "
            "are full of (zero or FF fill, NOP or padding bytes)"
        )
    else:
        n = len(longest)
        why = (
            f"Its longest run of fixed bytes is only {n} "
            f"byte{'s' if n > 1 else ''} ({_shown(longest)})"
        )
    why += (
        ", so YARA-X's quick pre-search finds it almost everywhere and "
        "has to check each of those places."
    )
    if jumps:
        why += (
            f" From each one the jump {jumps[0]} then looks far ahead "
            "for the rest."
        )
    return why + " Anchor it on a longer run of distinctive bytes."


def _modifiers(tail: str) -> List[str]:
    words = re.findall(r"[a-z0-9]+", tail)
    return [m for m in _MODIFIERS if m in words]


def _multiplied(mods: List[str]) -> str:
    if not mods:
        return ""
    return (
        f", and {' + '.join(mods)} multipl{'y' if len(mods) > 1 else 'ies'} "
        "the variants it is searched for"
    )


def _text(body: str) -> str:
    close = re.match(r'"(?:[^"\\]|\\.)*"', body)
    literal = close.group(0) if close else body
    tail = body[len(literal) :]
    n = len(re.sub(r"\\(x..|.)", "_", literal[1:-1]))
    return (
        f"The text is only {n} byte{'s' if n != 1 else ''} long"
        f"{_multiplied(_modifiers(tail))}, so YARA-X's quick pre-search "
        "finds it almost everywhere and has to check each of those "
        "places. Make it longer or more distinctive."
    )


def _class_end(regex: str, i: int) -> int:
    """Index after the character class that starts at regex[i], nested
    and POSIX classes included, or -1 if it is not closed."""
    depth, j = 0, i
    while j < len(regex):
        c = regex[j]
        if c == "\\":
            j += 2
        elif c == "[":
            depth, j = depth + 1, j + 1
            # A ] (or ^]) right after the opening bracket is literal.
            for lead in "^]":
                if regex.startswith(lead, j):
                    j += 1
        elif c == "]":
            depth, j = depth - 1, j + 1
            if depth == 0:
                return j
        else:
            j += 1
    return -1


def _escape_end(regex: str, i: int) -> int:
    """Index after the escape at regex[i], or -1 for one this does not
    follow (\\p{..}, \\x{..}, \\u...)."""
    nxt = regex[i + 1 : i + 2]
    if nxt == "x":
        return (
            i + 4
            if re.fullmatch(r"[0-9A-Fa-f]{2}", regex[i + 2 : i + 4])
            else -1
        )
    if nxt and (nxt in "dDwWsSbBnrtfvaAz" or not nxt.isalnum()):
        return i + 2
    return -1


def _pieces(regex: str) -> Optional[List[Tuple[str, str]]]:
    """Top-level (atom, quantifier) pairs, or None for an alternation at
    the top or a regex this does not follow."""
    pieces = []
    i = 0
    while i < len(regex):
        c = regex[i]
        if c in "|)" or c in "*+?{":
            return None
        if c == "\\":
            j = _escape_end(regex, i)
        elif c == "[":
            j = _class_end(regex, i)
        elif c == "(":
            depth, j = 0, i
            while j < len(regex):
                if regex[j] == "[":
                    j = _class_end(regex, j)
                    if j < 0:
                        return None
                    continue
                depth += {"(": 1, ")": -1}.get(regex[j], 0)
                j += 2 if regex[j] == "\\" else 1
                if depth == 0:
                    break
            if depth != 0:
                return None
        else:
            j = i + 1
        if j < 0:
            return None
        atom = regex[i:j]
        quant = _QUANTIFIER.match(regex, j)
        q = quant.group(0) if quant else ""
        i = quant.end() if quant else j
        if quant and regex.startswith("?", i):
            q, i = q + "?", i + 1
        # A plain group is only its pieces, as far as matching goes. Not
        # one with an inline flag in it: without the group around it, the
        # flag would reach the pieces after it.
        plain = atom[0] == "(" and not q and "(?" not in atom
        inner = _pieces(atom[1:-1]) if plain else None
        pieces.extend(inner or [(atom, q)])
    return pieces


def _bounds(q: str) -> Tuple[int, Optional[int]]:
    q = q.rstrip("?") if len(q) > 1 else q
    if q in ("", "*", "+", "?"):
        return {"": (1, 1), "*": (0, None), "+": (1, None), "?": (0, 1)}[q]
    low, comma, high = _QUANTIFIER.match(q).groups()  # type: ignore
    low = int(low or 0)
    if not comma:
        return low, low
    return low, int(high) if high else None


def _trim(pieces: List[Tuple[str, str]]) -> None:
    """Drop the optional pieces at one end and cut the loop left there to
    its fewest repeats: any text the regex matches still contains a match
    of the shorter one, and the other way round."""
    while pieces and pieces[-1][0] not in ("^", "$"):
        atom, q = pieces[-1]
        low, high = _bounds(q)
        if low == 0:
            pieces.pop()
            continue
        if low != high:
            pieces[-1] = (atom, "" if low == 1 else f"{{{low}}}")
        return


def _shortest(regex: str) -> Optional[str]:
    # Verbose mode makes spaces and # comments part of the syntax.
    if re.search(r"\(\?[a-zA-Z-]*x", regex):
        return None
    pieces = _pieces(regex)
    if not pieces:
        return None
    _trim(pieces)
    pieces.reverse()
    _trim(pieces)
    pieces.reverse()
    return "".join(atom + q for atom, q in pieces) or None


def _longest_literal(pieces: Optional[List[Tuple[str, str]]]) -> int:
    best = run = 0
    for atom, q in pieces or []:
        fixed = q == "" and bool(
            (len(atom) == 1 and atom not in ".^$")
            or re.fullmatch(r"\\(x..|\W)", atom)
        )
        run = run + 1 if fixed else 0
        best = max(best, run)
    return best


def _regex(name: str, body: str, presence_only: bool) -> str:
    close = re.match(r"/((?:[^/\\]|\\.)*)/([is]*)", body)
    if close is None:
        return "Its regex has no fixed text for YARA-X to anchor on."
    regex, flags = close.group(1), close.group(2)
    tail = body[close.end() :]
    mods = _modifiers(tail)
    pieces = _pieces(regex)
    n = _longest_literal(pieces)
    fixed = f"only {n} fixed character{'s' if n > 1 else ''} in a row"
    why = (
        f"Its regex has {fixed if n else 'no fixed text'}{_multiplied(mods)}: "
        "the rest is character classes and loops, so YARA-X tries it at "
        "almost every position in a file"
    )
    bare = re.sub(r"\\.|\[\^?\]?(?:[^\]\\]|\\.)*\]", "", regex)
    loop = re.search(r"[*+]|\{\d*,\}", bare)
    if loop:
        why += (
            f", and its open-ended loop ({loop.group(0)}) runs on as far "
            "as it can at each one"
        )
    why += "."
    shorter = _shortest(regex)
    rewrite = f"{name} = /{shorter}/{flags}{tail.rstrip()}"
    if (
        presence_only
        and "fullword" not in tail
        and shorter not in (None, regex)
        and len(rewrite) <= MAX_REWRITE
        and _compiles(f"{name} = /{regex}/{flags}{tail.rstrip()}", rewrite)
    ):
        why += (
            f" Faster, and the same files match: `{rewrite}` (the loop is "
            "cut to its fewest repeats, which the condition cannot tell "
            "apart). It still needs fixed text to be fast."
        )
    else:
        why += " Add a fixed piece of text to anchor it."
    return why


def _compiles(original: str, rewrite: str) -> bool:
    """Whether both pattern declarations compile with YARA-X's default
    syntax: a rewrite is only offered when it does."""
    source = "\n".join(
        f"rule r{n} {{ strings: {decl} condition: any of them }}"
        for n, decl in enumerate((original, rewrite))
    )
    try:
        # Adding the source checks it; building it is not needed.
        yara_x.Compiler().add_source(source)
    except Exception:
        return False
    return True


def _quoted_end(text: str, i: int, quote: str) -> int:
    """Index after the text string or regex that opens at text[i], or -1
    if it is not closed on its line."""
    j = i + 1
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
        elif c == quote:
            return j + 1
        elif c == "\n":
            return -1
        else:
            j += 1
    return -1


def _comment_end(text: str, i: int) -> int:
    """Index after the comment at text[i], i if there is none there, -1
    for one that is not closed."""
    if text.startswith("//", i):
        j = text.find("\n", i)
        return len(text) if j < 0 else j + 1
    if text.startswith("/*", i):
        j = text.find("*/", i + 2)
        return -1 if j < 0 else j + 2
    return i


_WORD = re.compile(r"!=|[$#@!][A-Za-z0-9_]*\*?|\w+|.")


def _condition_tokens(rest: str) -> Optional[List[str]]:
    """The tokens of the condition of the rule `rest` goes on with, from
    just after a pattern in its strings section, up to the brace that
    closes the rule: comments, text strings and regexes left out. None
    when the text is not what this expects."""
    i, n = 0, len(rest)
    tokens: List[str] = []
    in_condition = False
    prev = ""
    while i < n:
        if rest[i].isspace():
            i += 1
            continue
        after = _comment_end(rest, i)
        if after != i:
            if after < 0:
                return None
            i = after
            continue
        c = rest[i]
        regex = c == "/" and prev == ("matches" if in_condition else "=")
        if c == '"' or regex:
            i = _quoted_end(rest, i, c)
            if i < 0:
                return None
            while regex and i < n and rest[i].isalpha():
                i += 1
            prev = c
            continue
        if c == "{":
            if in_condition or prev != "=":
                return None
            # A hex string, which may hold comments.
            i += 1
            while i < n and rest[i] != "}":
                after = _comment_end(rest, i)
                if after < 0:
                    return None
                i = after if after != i else i + 1
            i += 1
            prev = "}"
            continue
        if c == "}":
            return tokens if in_condition else None
        word = _WORD.match(rest, i)
        assert word is not None
        token = word.group(0)
        i = word.end()
        if in_condition:
            tokens.append(token)
        elif token == ":" and prev == "condition":
            in_condition = True
        prev = token
    return None


def _presence_only(rest: str) -> bool:
    """Whether the condition of the rule `rest` goes on with only asks
    if patterns are present: no counts, offsets or lengths (#, @, !),
    no `at` or `in` anywhere in it, for one pattern, a set of them or
    a loop over them. It says no whenever it is not sure."""
    tokens = _condition_tokens(rest)
    if tokens is None:
        return False
    return not any(
        t in ("at", "in") or t[0] in "#@" or (t[0] == "!" and t != "!=")
        for t in tokens
    )


_XOR = re.compile(r"\bxor\b(?:\s*\(\s*(\w+)\s*(?:-\s*(\w+)\s*)?\))?")
_DECLARATION = re.compile(r"\$\w*\s*=\s*")
# Where a comment, a text string or a declaration can start.
_START = re.compile(r'[/"$]')


_MODIFIER = re.compile(
    r"(nocase|wide|ascii|fullword|private|xor(?:\s*\([^)]*\))?"
    r"|base64(?:wide)?(?:\s*\([^)]*\))?)(?!\w)"
)


def _modifier_run(text: str, i: int) -> Tuple[str, int]:
    """The modifiers that follow a text pattern's string, ending at
    text[i], and the index where the last of them ends."""
    words, last, n = [], i, len(text)
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        after = _comment_end(text, i)
        if after != i:
            if after < 0:
                break
            i = after
            continue
        found = _MODIFIER.match(text, i)
        if not found:
            break
        words.append(found.group(1))
        i = last = found.end()
    return " ".join(words), last


def _xor_keys(tail: str) -> int:
    """How many keys the xor modifier in `tail` tries, 0 if there is
    none or it can't be read."""
    found = _XOR.search(tail)
    if not found:
        return 0
    low, high = found.groups()
    if low is None:
        return 256
    try:
        first = int(low, 0)
        return int(high, 0) - first + 1 if high else 1
    except ValueError:
        return 0


def costly_xor(source: Union[str, bytes]) -> List[Tuple[int, int, str]]:
    """The text patterns that use xor with XOR_KEYS keys or more: the
    byte span of each declaration, and why it is slow. Each key is a
    separate pattern, 255 of them for a bare xor, so the search for it
    costs 0.3-1.1 CPU seconds per GB however short or long the text,
    where the same text without xor costs nothing. It is a warning only:
    a narrower range is faster but matches fewer files, so no rewrite is
    offered."""
    raw = source if isinstance(source, bytes) else source.encode("utf-8")
    # One character per byte, so the offsets are byte offsets.
    text = raw.decode("latin-1")
    found: List[Tuple[int, int, str]] = []
    i, n = 0, len(text)
    while i < n:
        after = _comment_end(text, i)
        if after < 0:
            break
        if after != i:
            i = after
            continue
        c = text[i]
        if c == '"':
            i = _quoted_end(text, i, c)
            if i < 0:
                break
            continue
        declared = _DECLARATION.match(text, i) if c == "$" else None
        if not declared:
            start = _START.search(text, i + 1)
            if start is None:
                break
            i = start.start()
            continue
        j = declared.end()
        if text.startswith('"', j):
            end = _quoted_end(text, j, '"')
            if end < 0:
                break
            tail, last = _modifier_run(text, end)
            keys = _xor_keys(tail)
            if keys >= XOR_KEYS:
                found.append((i, last, _xor_reason(keys)))
            i = end
        else:
            i = j
    return found


def _xor_reason(keys: int) -> str:
    return (
        f"The xor modifier makes YARA-X search for {keys} variants of "
        "this text, one for each key, and each is a separate pattern in "
        "its pre-search. That costs about 0.3-1 CPU seconds for every GB "
        "scanned, however short or long the text is; the same text "
        "without xor costs nothing. Narrowing the key range, for "
        "example xor(0x01-0x20), is faster, but then files XORed with "
        "other keys no longer match, so this is not changed for you."
    )
