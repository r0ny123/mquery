import importlib
import json
from typing import Any

import pytest
import yara_x

from tools.coverage import oracle
from tools.coverage.model import Model, literal_grams


def test_wide_grams_use_printable_units_at_every_offset():
    literal = b"\xffA\0\n\0B\0C\0D\0~\0"
    assert {
        key.to_bytes(8, "little")
        for width, key in literal_grams(literal)
        if width == 8
    } == {b"B\0C\0D\0~\0"}
    assert {width for width, _ in literal_grams(b"B\0C\x01D\0~\0")} == {4}

    wide = "ABCD".encode("utf-16le")
    decoy = b"\xff".join(wide[i : i + 4] for i in range(5))
    model = Model({"r": {"lit": wide.hex()}})
    for data in (decoy, b"x" + wide, wide, b""):
        model.add(data)
    assert list(model.results()) == [("r", 0b0110, 0b1111)]


def test_short_literals_only_use_exact_three_byte_grams():
    assert (
        literal_grams(b"")
        == literal_grams(b"a")
        == literal_grams(b"ab")
        == set()
    )
    assert literal_grams(b"abc") == {(3, int.from_bytes(b"abc", "little"))}
    assert literal_grams(b"abcd") == {(4, int.from_bytes(b"abcd", "little"))}
    model = Model({"three": {"lit": "616263"}, "two": {"lit": "6162"}})
    for data in (b"", b"ab", b"aabc", b"abx", b"abc"):
        model.add(data)
    assert list(model.results()) == [
        ("three", 0b10100, 0b11111),
        ("two", 0b11111, 0b11111),
    ]


def test_literal_requires_grams_without_requiring_the_full_substring():
    model = Model({"r": {"lit": b"ABCDE".hex()}})
    for data in (b"ABCDE", b"BCDE..ABCD", b"ABCD..BCDF"):
        model.add(data)
    assert list(model.results()) == [("r", 0b011, 0b111)]


def test_threshold_and_size_projection():
    model = Model(
        {
            "r": {
                "min": 2,
                "of": [
                    {"and": [{"lit": "616263"}, {"filesize_lt": 5}]},
                    {"or": [{"lit": "646566"}, {"filesize_le": 0}]},
                    {"size": [[4, 4]]},
                ],
            },
        }
    )
    for data in (b"", b"abc", b"abc!", b"def!", b"abcdef", b"!"):
        model.add(data)
    assert list(model.results()) == [("r", 0b001100, 0b101111)]


@pytest.mark.parametrize(
    ("pattern", "hits", "decoy", "candidates"),
    [
        ('"aBc" nocase', b"aBC", b"afC", 0b001),
        ('"abcd" xor(1-2)', bytes(b ^ 2 for b in b"abcd"), b"abcd", 0b001),
        ("{ 41 42 43 [1-3] 44 45 46 47 }", b"ABCxDEFG", b"DEFGABC", 0b011),
        ('"ab"', b"ab", b"xx", 0b111),
    ],
)
def test_translator_lowering(pattern, hits, decoy, candidates):
    translator: Any = importlib.import_module("yx2ursa")
    source = f"rule r {{ strings: $a = {pattern} condition: $a }}"
    translated = translator.translate(source)["rules"][0]
    model = Model({"r": translated["ir"]})
    for data in (hits, decoy, b""):
        model.add(data)
    compiled = yara_x.compile(source)
    assert compiled.scan(hits).matching_rules
    assert not compiled.scan(decoy).matching_rules
    assert list(model.results()) == [("r", candidates, 0b111)]


@pytest.mark.parametrize(
    ("outcomes", "message"),
    [
        ([], "missing truth"),
        ([(0, []), (0, [])], "duplicate or foreign truth file"),
        ([(1, [])], "duplicate or foreign truth file"),
        ([(0, ["a", "a"])], "duplicate truth match"),
        ([(0, ["b"])], "foreign truth rule"),
    ],
)
def test_rejects_inconsistent_truth(outcomes, message):
    with pytest.raises(ValueError, match=message):
        oracle.collect_truth(outcomes, 1, {"a"})


def test_rejects_unknown_ir_in_every_branch():
    with pytest.raises(ValueError, match="invalid query IR"):
        Model({"r": {"or": ["all", {"future_operator": []}]}})


@pytest.mark.parametrize("plant_drop", [False, True])
def test_oracle_reports_a_planted_candidate_drop(
    tmp_path, monkeypatch, plant_drop
):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yar").write_text(
        "private rule helper { condition: true }\n"
        'rule same { strings: $a = "ABCDE" condition: helper and $a and filesize < 6 }',
        encoding="utf-8",
    )
    (rules / "b.yar").write_text("rule same { condition: filesize == 0 }")
    manifest = tmp_path / "files.txt"
    manifest.write_text("hit\ndecoy\nempty\n")
    for name, data in [
        ("hit", b"ABCDE"),
        ("decoy", b"BCDEABCD"),
        ("empty", b""),
    ]:
        (tmp_path / name).write_bytes(data)
    out = tmp_path / "out"
    original = Model.results
    if plant_drop:

        def drop_one(model):
            for key, candidates, gate in original(model):
                yield (
                    key,
                    candidates & ~1 if key[1] == "a.yar" else candidates,
                    gate,
                )

        monkeypatch.setattr(Model, "results", drop_one)

    exit_code = oracle.main(
        [
            "--rules",
            f"pack={rules}",
            "--files",
            str(manifest),
            "--out",
            str(out),
            "--dump-candidates",
        ]
    )

    assert exit_code == int(plant_drop)
    report = json.loads((out / "summary.json").read_text())
    assert report["true_pairs"] == 2
    assert report["misses"] == int(plant_drop)
    assert report["rules"] == 2
    assert report["brute_bytes"] == 26
    assert report["size_eligible_bytes"] == 5
    assert report["candidate_bytes"] == (0 if plant_drop else 5)
    assert report["percentiles"]["candidate_count"] == {
        "p50": 0 if plant_drop else 1,
        "p90": 1,
        "p99": 1,
    }
    rows = [
        json.loads(line)
        for line in (out / "rules.jsonl").read_text().splitlines()
    ]
    assert [row["misses"] for row in rows] == [[0] if plant_drop else [], []]
    expected_order = [
        ["pack", "a.yar", "same"],
        ["pack", "b.yar", "same"],
    ]
    if plant_drop:
        expected_order.reverse()
    assert [row["rule"] for row in report["worst_rules"]] == expected_order
    dump = [
        json.loads(line)
        for line in (out / "candidates.jsonl").read_text().splitlines()
    ]
    assert [row["file_ids"] for row in dump] == [
        [] if plant_drop else [0],
        [2],
    ]


def test_scan_error_fails_the_run(tmp_path, monkeypatch, capsys):
    class BrokenScanner:
        def __init__(self, rules):
            pass

        def set_timeout(self, timeout):
            pass

        def scan(self, data):
            raise yara_x.TimeoutError("test timeout")

    monkeypatch.setattr(oracle.yara_x, "Scanner", BrokenScanner)
    (tmp_path / "ok.yar").write_text("rule r { condition: true }")
    (tmp_path / "sample").write_bytes(b"")
    (tmp_path / "files").write_text("sample\n")
    out = tmp_path / "out"
    assert (
        oracle.main(
            [
                "--rules",
                f"pack={tmp_path}",
                "--files",
                str(tmp_path / "files"),
                "--out",
                str(out),
            ]
        )
        == 1
    )
    assert "truth failed for file 0" in capsys.readouterr().err
    assert not out.exists()
