import json
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from argparse import Namespace
from pathlib import Path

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


def check_summary(tmp_path, bound):
    keys = dict(
        rerun_unchanged_files_scanned=0,
        canary_misses=0,
        bytes_kept_vs_brute_force=0.5,
        canary_bound_max=bound,
    )
    params = dict(count=50, rules_total=bench.RULES_PIN[0])
    params["rules_hash"] = bench.RULES_PIN[1]
    path = tmp_path / "s.json"
    path.write_text(
        json.dumps(
            dict(
                index=dict(files=50),
                params=params,
                headline={k: bench.number(v) for k, v in keys.items()},
            )
        )
    )
    return Namespace(summary=path, count=50)


def test_check_needs_a_finished_canary_audit(tmp_path):
    with pytest.raises(SystemExit) as stop:
        bench.check(check_summary(tmp_path, 0.09))
    assert stop.value.code == 0
    with pytest.raises(SystemExit, match="no canary audit finished"):
        bench.check(check_summary(tmp_path, float("nan")))


def test_run_keeps_a_rules_dir_it_did_not_make(tmp_path):
    # The launcher with a corpus fetch that does nothing and no network.
    here = tmp_path / "tools" / "bench"
    here.mkdir(parents=True)
    shutil.copy(Path(bench.__file__).with_name("run.sh"), here)
    (here / "fetch.py").write_text("")
    out = tmp_path / "out"
    (out / "rules").mkdir(parents=True)
    (out / "rules" / "mine.yar").write_text("rule mine { condition: true }")
    env = dict(os.environ, GIT_ALLOW_PROTOCOL="file")
    run = subprocess.run(
        ["bash", here / "run.sh", "--out", out],
        env=env,
        capture_output=True,
        text=True,
    )
    assert run.returncode != 0
    assert "not the benchmark's" in run.stderr
    assert (out / "rules" / "mine.yar").exists()


def _run_with_fetch(tmp_path, fetch):
    """run.sh over a marked rules checkout at another commit, with a git
    whose fetch runs the shell `fetch` (no network here)."""
    here = tmp_path / "tools" / "bench"
    here.mkdir(parents=True)
    shutil.copy(Path(bench.__file__).with_name("run.sh"), here)
    (here / "fetch.py").write_text("")
    out = tmp_path / "out"
    (out / "rules" / ".git").mkdir(parents=True)
    (out / "rules" / ".git" / "mquery-bench").touch()
    bin = tmp_path / "bin"
    bin.mkdir()
    real = shutil.which("git")
    (bin / "git").write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f'  *" fetch "*) {fetch.format(out=out)};;\n'
        '  *" checkout "*) exit 0;;\n'
        "esac\n"
        f'exec {real} "$@"\n'
    )
    (bin / "git").chmod(0o755)
    env = dict(os.environ, PATH=f"{bin}:{os.environ['PATH']}")
    run = subprocess.run(
        ["bash", here / "run.sh", "--out", out],
        env=env,
        capture_output=True,
        text=True,
    )
    return run, out


def test_run_replaces_only_its_own_rules_checkout(tmp_path):
    # One swapped in for the checkout meanwhile (here: during the fetch)
    # is put back untouched.
    run, out = _run_with_fetch(
        tmp_path,
        'rm -rf "{out}/rules"; mkdir -p "{out}/rules/.git"; '
        'echo mine > "{out}/rules/mine.yar"; exit 0',
    )
    assert run.returncode == 2 and "not the benchmark's" in run.stderr
    assert (out / "rules" / "mine.yar").read_text() == "mine\n"
    assert [p.name for p in out.iterdir()] == ["rules"]


def test_a_failed_rules_fetch_leaves_nothing_behind(tmp_path):
    run, out = _run_with_fetch(tmp_path, "exit 1")
    assert run.returncode != 0
    assert [p.name for p in out.iterdir()] == ["rules"]
