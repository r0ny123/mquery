"""Quick hunts: a YARA-X rule made from a hex string, a text string or a
file hash, for a search that needs no rule written by hand."""

import re

# Longest quick pattern, in bytes. A longer one is a rule to write.
MAX_BYTES = 4096
# A hash's name, from the length of its hex digest.
HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"[0-9a-f]*")


class QuickError(ValueError):
    """The value can't be searched for as asked."""


def _hex_bytes(value: str) -> bytes:
    digits = "".join(value.split()).lower()
    if not _HEX.fullmatch(digits) or len(digits) % 2:
        raise QuickError("hex wants pairs of digits 0-9 and a-f")
    data = bytes.fromhex(digits)
    if not 2 <= len(data) <= MAX_BYTES:
        raise QuickError(f"hex wants 2 to {MAX_BYTES} bytes")
    return data


def _literal(text: str) -> str:
    """A YARA string literal holding the UTF-8 bytes of `text`. Each byte
    outside printable ASCII, a quote and a backslash is a \\x escape, so
    the rule is the same bytes whatever the text holds."""
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise QuickError("text is not valid Unicode") from None
    if not 2 <= len(data) <= MAX_BYTES:
        raise QuickError(f"text wants 2 to {MAX_BYTES} bytes")
    return "".join(
        chr(b) if 0x20 <= b < 0x7F and b not in b'"\\' else f"\\x{b:02x}"
        for b in data
    )


def hash_kind(value: str) -> str:
    """md5, sha1 or sha256, by the length of the hex digest."""
    digest = value.strip().lower()
    kind = HASHES.get(len(digest))
    if kind is None or not _HEX.fullmatch(digest):
        raise QuickError(
            "a hash is 32, 40 or 64 hex digits (md5, sha1, sha256)"
        )
    return kind


def rule(
    kind: str,
    value: str,
    ascii: bool = False,
    wide: bool = False,
    nocase: bool = False,
) -> str:
    """The rule that searches for `value`. `kind` is "hex", "text" or
    "hash"; the modifiers are for text and default to ascii."""
    if kind == "hash":
        name = hash_kind(value)
        digest = value.strip().lower()
        return (
            'import "hash"\n\n'
            f"rule quick_{name} {{\n"
            "    condition:\n"
            f'        hash.{name}(0, filesize) == "{digest}"\n'
            "}\n"
        )
    if kind == "hex":
        pattern = "{ " + _hex_bytes(value).hex(" ").upper() + " }"
    elif kind == "text":
        if wide and not value.isascii():
            # wide puts a zero after each byte, which is UTF-16 for ASCII
            # only.
            raise QuickError("wide text must be ASCII; search UTF-16 as hex")
        modifiers = [
            m
            for m, on in [
                ("ascii", ascii and wide),
                ("wide", wide),
                ("nocase", nocase),
            ]
            if on
        ]
        pattern = " ".join([f'"{_literal(value)}"', *modifiers])
    else:
        raise QuickError(f"unknown quick search kind {kind!r}")
    return (
        f"rule quick_{kind} {{\n"
        "    strings:\n"
        f"        $a = {pattern}\n"
        "    condition:\n"
        "        $a\n"
        "}\n"
    )
