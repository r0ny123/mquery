"""Quick hunts: the rule made for a hex string, a text or a hash is the
one a person would write, for YARA-X and for the index."""

import hashlib
import random

import pytest
import yara_x
from fastapi import HTTPException

from .. import admission, app, quick, translator
from ..lib import indexbackend
from ..schema import QuickRequestSchema
from . import test_admission

env = test_admission.env


def cases(sample: bytes):
    """(quick.rule arguments, the same rule written by hand); the hashes
    are of `sample`."""
    md5, sha1, sha256 = (
        hashlib.new(name, sample).hexdigest()
        for name in ("md5", "sha1", "sha256")
    )

    def text(pattern):
        return f"rule h {{ strings: $x = {pattern} condition: $x }}"

    def digest(name, value):
        return (
            f'import "hash" rule h {{ condition: '
            f'hash.{name}(0, filesize) == "{value}" }}'
        )

    return [
        (("hex", "4d5a9000"), text("{ 4d 5a 90 00 }")),
        (("hex", "4D 5A 90 00 03 00 00 00"), text("{ 4D5A900003000000 }")),
        (("hex", " 50 45\n00\t00 "), text('"PE\\x00\\x00"')),
        (("hex", "e8000000005d"), text("{ E8 00 00 00 00 5D }")),
        (("text", "This program cannot"), text('"This program cannot"')),
        (("text", "kernel32.dll", 0, 0, 1), text('"kernel32.dll" nocase')),
        (("text", "LoadLibraryA", 0, 1), text('"LoadLibraryA" wide')),
        (("text", "GetProcAddr", 1, 1), text('"GetProcAddr" wide ascii')),
        (
            ("text", "VirtualAlloc", 0, 1, 1),
            text('"VirtualAlloc" nocase wide'),
        ),
        (
            ("text", "cmd.exe /c", 1, 1, 1),
            text('"cmd.exe /c" ascii wide nocase'),
        ),
        (("text", 'say "hi"'), text('"say \\"hi\\""')),
        (("text", "C:\\Windows\\Sys"), text('"C:\\\\Windows\\\\Sys"')),
        (("text", "tab\there"), text('"tab\\there"')),
        (("text", "line\r\n"), text('"line\\r\\n"')),
        (("text", "é€uro"), text('"é€uro"')),
        (("text", "a\x00b"), text("{ 61 00 62 }")),
        (("text", "http://", 1), text('"http://" ascii')),
        (("hash", md5), digest("md5", md5)),
        (("hash", sha1.upper()), digest("sha1", sha1)),
        (("hash", f" {sha256} "), digest("sha256", sha256)),
    ]


def matching(source, files):
    rules = yara_x.compile(source)
    return [bool(rules.scan(data).matching_rules) for data in files]


def index_ir(db, source):
    admitted = admission.admit(db, source)
    assert admitted.error is None, admitted.error
    plan = translator.plan(admitted)
    return indexbackend.query_ir(plan.query, admitted.translation.result)


SAMPLE = b"MZ\x90\x00\x03\x00\x00\x00 a\x00b quick sample"
WIDE = "LoadLibraryA GetProcAddr VirtualAlloc cmd.exe /c".encode("utf-16-le")
FILES = [
    SAMPLE,
    WIDE,
    WIDE.upper(),
    b"..PE\x00\x00..\xe8\x00\x00\x00\x00\x5d This program cannot",
    b'KERNEL32.DLL say "hi" C:\\Windows\\Sys tab\there line\r\n',
    "é€uro http:// CMD.EXE /C kernel32.dll".encode(),
    b"nothing to see",
]


def test_quick_rules_equal_hand_written_ones(env):
    for args, hand in cases(SAMPLE):
        made = quick.rule(*args)
        assert matching(made, FILES) == matching(hand, FILES), args
        assert any(matching(made, FILES)), args
        assert index_ir(env.db, made) == index_ir(env.db, hand), args


def test_text_escaping_keeps_the_bytes(env):
    # The API refuses such text before it gets here.
    with pytest.raises(quick.QuickError):
        quick.rule("text", "\ud800ab")
    alphabet = [
        '"',
        "\\",
        "\x00",
        "\n",
        "\t",
        "\x7f",
        "é",
        "€",
        "😀",
        "a",
        "Z",
    ]
    rng = random.Random(7)
    for n in range(300):
        value = "".join(rng.choices(alphabet, k=rng.randint(2, 12)))
        data = value.encode()
        made = quick.rule("text", value, nocase=bool(n % 2))
        same = quick.rule("hex", data.hex())
        files = [b"x" + data + b"y", data[:-1], b"x" + data[1:]]
        if n % 2 == 0:
            # Exactly these bytes, as the same hex rule matches them.
            assert matching(made, files) == matching(same, files), value
        else:
            assert matching(made, files)[0], value
        if n < 40 and n % 2 == 0:
            assert index_ir(env.db, made) == index_ir(env.db, same), value


@pytest.mark.parametrize(
    "kind, value, flags",
    [
        ("hex", "4d5", {}),
        ("hex", "4d", {}),
        ("hex", "4d 5g", {}),
        ("hex", "0x4d5a", {}),
        ("hex", "{ 4d 5a } $", {}),
        ("hex", "00" * (quick.MAX_BYTES + 1), {}),
        ("text", "a", {}),
        ("text", "é€", {"wide": True}),
        ("hash", "abc", {}),
        ("hash", "z" * 32, {}),
        ("hash", "0" * 33, {}),
    ],
)
def test_bad_values_are_refused(kind, value, flags):
    with pytest.raises(quick.QuickError):
        quick.rule(kind, value, **flags)
    request = QuickRequestSchema(kind=kind, value=value, **flags)
    with pytest.raises(HTTPException) as caught:
        app.quick_rule(request)
    assert caught.value.status_code == 400


def test_a_hash_is_a_hash_module_rule():
    sha256 = hashlib.sha256(SAMPLE).hexdigest()
    answer = app.quick_rule(QuickRequestSchema(kind="hash", value=sha256))
    assert answer.rule == quick.rule("hash", sha256)
    assert f'hash.sha256(0, filesize) == "{sha256}"' in answer.rule
