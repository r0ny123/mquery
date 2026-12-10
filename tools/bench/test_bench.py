import json
import xml.etree.ElementTree as ET
from argparse import Namespace

import bench
import pytest


def test_spread_is_median_min_max():
    assert bench.spread([3.0, 1.0, 2.0]) == (2.0, 1.0, 3.0)


def test_bound_only_for_finished_audits():
    audit = dict(status="complete", sampled=10, scanned=10, skipped=0)
    assert bench.bound(audit) == 0.0  # fewer than 32 drawn: all were checked
    full = dict(audit, sampled=32, scanned=32)
    assert bench.bound(full) == pytest.approx(0.0894, abs=1e-4)
    assert bench.bound(dict(full, status="partial")) is None
    assert bench.bound(dict(full, status="miss")) is None


def test_charts_are_valid_svg():
    ET.fromstring(bench.cdf_svg("t", [0.0, 0.0, 0.5, 1.0]))
    ET.fromstring(
        bench.bars_svg("t", [("a", 1.0, 0.5, 1.5), ("b", 2.0, 1.0, 3.0)])
    )


def summary(tmp_path, name, value, lo, hi, count=50):
    params = dict.fromkeys(bench.PARAMS, 1) | dict(count=count)
    head = dict(x=bench.number(value, lo, hi))
    path = tmp_path / name
    path.write_text(json.dumps(dict(headline=head, params=params)))
    return path


@pytest.mark.parametrize(("other", "code"), [(1.05, 0), (3.0, 1)])
def test_compare_agrees_within_ten_percent_or_overlap(tmp_path, other, code):
    a = summary(tmp_path, "a.json", 1.0, 0.99, 1.01)
    b = summary(tmp_path, "b.json", other, other - 0.01, other + 0.01)
    with pytest.raises(SystemExit) as stop:
        bench.compare(Namespace(summaries=[a, b]))
    assert stop.value.code == code


def test_compare_refuses_runs_with_different_inputs(tmp_path):
    a = summary(tmp_path, "a.json", 1.0, 1.0, 1.0)
    b = summary(tmp_path, "b.json", 1.0, 1.0, 1.0, count=1000)
    with pytest.raises(SystemExit, match="different inputs"):
        bench.compare(Namespace(summaries=[a, b]))
