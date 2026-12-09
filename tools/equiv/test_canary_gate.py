import hashlib
import random

import pytest

import canary_gate
from canary_gate import (
    SIZE_STEP,
    audit,
    compare,
    index_ir,
    make_mutants,
    mutate,
    relax,
    within_budget,
)
from irev import Chunker, ev_ir
from ursadb_coverage import Unit


def lit(data):
    return {"lit": data.hex()}


@pytest.mark.parametrize(
    "kind,plan,data,recovers",
    [
        ("extra gram", lit(b"abcdef"), b"abcdef", True),
        ("shifted gram", lit(b"abcdef"), b"abcdef", True),
        (
            "dropped branch",
            {"or": [lit(b"abcde"), lit(b"vwxyz")]},
            b"abcde",
            False,
        ),
        (
            "dropped branch",
            {"min": 2, "of": [lit(b"abcde"), lit(b"vwxyz"), lit(b"pqrst")]},
            b"abcdevwxyz",
            True,
        ),
        ("size", {"filesize_lt": SIZE_STEP + 2}, bytes(SIZE_STEP + 1), True),
        ("wide", lit(b"abcd"), b"abcd", False),
    ],
)
def test_mutation_loses_a_candidate_and_relaxation_can_recover_it(
    kind, plan, data, recovers
):
    index = Chunker()
    changed = mutate(plan, kind, random.Random(1))
    assert ev_ir(plan, data, index)
    assert not ev_ir(index_ir(changed), data, index)
    assert ev_ir(relax(index_ir(changed)), data, index) is recovers


def test_relaxation_drops_locality():
    left, right = b"abcd", b"efgh"
    data = left + b"\x00" * 35000 + right
    plan = {"near": {"and": [lit(left), lit(right)]}, "span": 256}
    assert not ev_ir(plan, data, Chunker())
    assert ev_ir(relax(plan), data, Chunker())


def test_audit_scans_the_original_rule_at_the_same_byte_cap(tmp_path):
    unit = Unit(
        "signator", "test.yar", 'rule r { strings: $a = "find" condition: $a }'
    )
    rid = unit.rid("r")
    outcomes = {}
    files = []
    sizes = []
    for i, data in enumerate((b"oversized", b"no", b"find", b"?", b"!")):
        path = tmp_path / str(i)
        path.write_bytes(data)
        fid = path.name
        files.append((fid, str(path)))
        sizes.append(len(data))
        outcomes[fid] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "hits": [rid] if i == 2 else [],
        }

    order = within_budget(range(len(files)), sizes, 7)
    result = audit(order, files, outcomes, unit, rid, 120)
    assert result["bytes_scanned"] == 7
    assert result["first_hit"] == {
        "file": "2",
        "sha256": outcomes["2"]["sha256"],
        "bytes": 6,
    }


def test_seeded_proposals_only_use_rules_with_true_pairs():
    plans = {
        "matched": {"and": [lit(b"abcd"), {"filesize_lt": 100}]},
        "unmatched": lit(b"efgh"),
    }
    positives = {"matched": {0}}
    first = make_mutants(plans, positives, 7)
    second = make_mutants(plans, positives, 7)
    for kind in ("extra gram", "shifted gram", "size", "wide") * 2:
        proposal = next(first)
        assert proposal == next(second)
        assert proposal[:2] == (kind, "matched")


@pytest.mark.parametrize("minimum, attempts", [(1, 4), (3, 5)])
def test_comparison_audits_only_distinct_mutants_that_lose_matches(
    monkeypatch, minimum, attempts
):
    plan = lit(b"find")
    first = ("extra gram", "r", (), {**plan, "extra": b"abcd".hex()})
    second = ("shifted gram", "r", (), {**plan, "extra": b"ind\0".hex()})
    ineffective = ("extra gram", "r", (), {**plan, "extra": plan["lit"]})
    proposals = [ineffective, first, first, second, second, first]
    monkeypatch.setattr(
        canary_gate, "make_mutants", lambda *_: iter(proposals)
    )
    monkeypatch.setattr(canary_gate, "MIN_EFFECTIVE", minimum)
    monkeypatch.setattr(canary_gate, "MAX_ATTEMPTS", 5)
    monkeypatch.setattr(canary_gate, "MUTATION_BATCH", 4)
    monkeypatch.setattr(canary_gate, "UNIFORM_DENOMINATOR", 1)

    samples = [b"find", b"miss"]
    files = [(str(i), "") for i in range(len(samples))]
    outcomes = {
        "0": {"hits": ["r"], "size": 4},
        "1": {"hits": [], "size": 4},
    }
    audits = []

    def candidates(index, queries):
        return [
            {
                cid
                for cid, data in enumerate(samples)
                if ev_ir(q, data, Chunker())
            }
            for q in queries
        ]

    def audit(order, *_):
        audits.append(list(order))

    monkeypatch.setattr(canary_gate, "candidates", candidates)
    monkeypatch.setattr(canary_gate, "audit", audit)
    args = type("Args", (), {"seed": 7, "timeout": 120})()
    rows, counts, tried = compare(
        None, files, outcomes, {"r": None}, {"r": plan}, args
    )

    assert tried == attempts
    assert counts["extra gram"] == {"generated": 2, "effective": 1}
    assert counts["shifted gram"] == {"generated": 1, "effective": 1}
    assert [row["attempt"] for row in rows] == [2, 4]
    assert all(row["lost"] == 1 and row["byte_budget"] == 8 for row in rows)
    assert len(audits) == 2 * len(rows)
