"""Check the installed wheel and the scanner used by mquery."""

import base64
import json
from importlib.metadata import version
from pathlib import Path
import os
import re

import yara_x
import yx2ursa


def selects(query, sample):
    if query == "all":
        return True
    if "lit" in query:
        return bytes.fromhex(query["lit"]) in sample
    if "or" in query:
        return any(selects(q, sample) for q in query["or"])
    if "and" in query:
        return all(selects(q, sample) for q in query["and"])
    if "filesize_lt" in query:
        return len(sample) < query["filesize_lt"]
    if "filesize_le" in query:
        return len(sample) <= query["filesize_le"]
    if "size" in query:
        return any(lo <= len(sample) <= hi for lo, hi in query["size"])
    return sum(selects(q, sample) for q in query["of"]) >= query["min"]


def check(source, samples):
    rules = yara_x.compile(source)
    result = yx2ursa.translate(source)
    assert isinstance(result, dict)
    for data in samples:
        assert rules.scan(data).matching_rules, (source, data)
        assert selects(result["combined_ir"], data), (result, data)
    return result


manifest = Path(__file__).resolve().parents[2] / "Cargo.toml"
parser_pin = re.search(
    r'^yara-x-parser = "(=[^"]+)"$', manifest.read_text(), re.MULTILINE
).group(1)
assert parser_pin == "=" + version("yara-x")
# mquery compares these two at runtime before it trusts a query.
assert yx2ursa.PARSER_VERSION == version("yara-x")
# And keys what it remembers on the build, not on the package version.
assert re.fullmatch(r"[0-9.]+-[0-9a-f]{16}", yx2ursa.BUILD_ID), yx2ursa.BUILD_ID
print(f"Scanner and parser pins agree at {parser_pin[1:]}")

os.environ["YX2URSA_MUTATE"] = "not,eq0,rewide,b64"
check(
    "rule r { strings: $a=/(?-i:ABCDEF)/i condition: $a }",
    [b"ABCDEF", b"abcdef"],
)
check('rule r { strings: $a="abc" condition: not $a }', [b""])
check("rule r { condition: filesize == 0 }", [b""])
check("rule r { condition: filesize > 1 and filesize <= 64 }", [b"abc", b"-" * 64])
check(
    "rule r { strings: $a={ ?a 11 22 33 a? } condition: $a }",
    [bytes.fromhex("fa112233a4")],
)
check(
    "rule r { strings: $a=/abc/ wide condition: $a }",
    ["abc".encode("utf-16le")],
)

alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
rotated = alphabet[1:] + alphabet[:1]
for wide_text in (False, True):
    for wide_result in (False, True):
        literal = "ipsum".encode("utf-16le" if wide_text else "ascii")
        modifier = "base64wide" if wide_result else "base64"
        source = f'rule r {{ strings: $a="ipsum" {modifier}("{rotated.decode()}") {"wide" if wide_text else ""} condition: $a }}'
        samples = []
        for prefix in (b"", b"1", b"12"):
            encoded = base64.b64encode(prefix + literal + b"tail").translate(
                bytes.maketrans(alphabet, rotated)
            )
            samples.append(
                encoded.decode().encode("utf-16le") if wide_result else encoded
            )
        check(source, samples)

sized = 'rule r { strings: $a="abc" condition: $a and filesize < 1KB }'
result = check(sized, [b"abc", b"abc" + b"-" * 1020])
assert result["combined"] == "({616263} & filesize < 1024)"
assert not selects(result["combined_ir"], b"abc" + b"-" * 1021)
assert yx2ursa.translate(sized, filesize=False)["combined"] == "{616263}"

source = 'rule r { strings: $a="abc" condition: $a }'
assert (
    yx2ursa.translate(source, limits={"max_rule_size": 0})["combined"] == "{}"
)
assert yx2ursa.translate(source)["combined"] == "{616263}"
regex = r"rule r { strings: $a=/abc\R/ condition: $a }"
assert yx2ursa.translate(regex)["combined"] == "{}"
assert yx2ursa.translate(regex, relaxed_re=True)["combined"] == "{61626352}"
near = yx2ursa.translate(source, near=yx2ursa.NEAR_SPAN)
assert near["combined_ir"] == {"near": {"lit": "616263"}, "span": 3}
assert near["combined"] == "{616263}"
assert "near" not in json.dumps(yx2ursa.translate(source)["combined_ir"])
long = 'rule r { strings: $a="%s" condition: $a }' % ("a" * 257)
long = yx2ursa.translate(long, near=256)["combined_ir"]
assert "near" not in json.dumps(long)
print(
    "Wheel smoke passed: inline flags, empty files, hex, wide, base64 alignments, filesize, limits, relaxed regex, near"
)
