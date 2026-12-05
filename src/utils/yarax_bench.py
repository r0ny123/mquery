"""Files per CPU-second of the scan loop, three ways.

  libyara          what the worker does today: compile the rule for every
                   batch, then yara-python on each file path
  yarax-per-batch  a straight port: compile with YARA-X for every batch
  yarax-once       the YARA-X worker: load the artifact compiled at
                   submission once, keep one scanner, read + scan

Only benign files are read, nothing is executed. Run from src/:

  python -m utils.yarax_bench --rules /path/to/rules --files /usr/lib

Without --rules it makes up a synthetic pack. The page cache is warmed
first, numbers are the median of --repeat runs of the whole file list.
"""

import argparse
import os
import statistics
import time
from typing import Callable, Dict, List, Tuple

import yara  # type: ignore

from lib import yarax

Verdicts = Dict[str, Tuple[str, ...]]


def load_rules(directory: str, count: int) -> str:
    paths = sorted(
        os.path.join(root, name)
        for root, _, names in os.walk(directory)
        for name in names
        if name.endswith((".yar", ".yara"))
    )
    if count:
        paths = paths[:count]
    sources = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as handle:
            sources.append(handle.read())
    return "\n".join(sources)


def synthetic_rules(count: int) -> str:
    rules = []
    for i in range(count):
        rules.append(
            f"rule synthetic_{i} {{ strings: "
            f'$a = "bench_{i:06d}_marker" $b = {{ 48 8B {i % 256:02X} '
            f"{(i >> 8) % 256:02X} E8 ?? ?? ?? ?? 48 89 }} "
            f"condition: $a or #b > 3 }}"
        )
    return "\n".join(rules)


def pick_files(directory: str, count: int, max_size: int) -> List[str]:
    found = []
    for root, _, names in os.walk(directory):
        for name in sorted(names):
            path = os.path.join(root, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if 0 < os.path.getsize(path) <= max_size and os.access(
                path, os.R_OK
            ):
                found.append(path)
        if len(found) >= count * 4:
            break
    return sorted(found)[:count]


def batches(files: List[str], size: int) -> List[List[str]]:
    return [files[i : i + size] for i in range(0, len(files), size)]


def run_libyara(source: str, files: List[str], batch: int) -> Verdicts:
    verdicts = {}
    for chunk in batches(files, batch):
        rules = yara.compile(source=source)
        for path in chunk:
            verdicts[path] = tuple(sorted(m.rule for m in rules.match(path)))
    return verdicts


def run_yarax_per_batch(source: str, files: List[str], batch: int) -> Verdicts:
    verdicts = {}
    for chunk in batches(files, batch):
        scanner = yarax.FileScanner(yarax.compile_rules(source).rules)
        for path in chunk:
            verdicts[path] = scan_one(scanner, path)
    return verdicts


def scan_one(scanner: yarax.FileScanner, path: str) -> Tuple[str, ...]:
    outcome = scanner.scan(yarax.read_file(path))
    if not outcome.is_verdict:
        raise RuntimeError(f"{path}: {outcome.kind} {outcome.reason}")
    return outcome.rules


def measure(
    run: Callable[[], Verdicts], repeat: int, files: int
) -> Tuple[float, Verdicts]:
    """Median files per CPU-second over `repeat` runs."""
    rates = []
    verdicts: Verdicts = {}
    for _ in range(repeat):
        started = time.process_time()
        verdicts = run()
        rates.append(files / (time.process_time() - started))
    return statistics.median(rates), verdicts


def run_yarax_once(submitted: yarax.Compiled, files: List[str]) -> Verdicts:
    # The whole per-worker cost: one artifact load, one scanner.
    rules = yarax.load_rules(
        submitted.blob, submitted.sha256, yarax.engine_version()
    )
    scanner = yarax.FileScanner(rules)
    return {path: scan_one(scanner, path) for path in files}


def bench_pack(source: str, files: List[str], batch: int, repeat: int) -> str:
    """One row of the table for one rule pack."""
    submitted = yarax.compile_rules(source)
    rules_total = sum(1 for _ in submitted.rules)
    started = time.perf_counter()
    yarax.load_rules(submitted.blob, submitted.sha256, yarax.engine_version())
    load_ms = (time.perf_counter() - started) * 1000

    n = len(files)
    lib, lib_verdicts = measure(
        lambda: run_libyara(source, files, batch), repeat, n
    )
    per_batch, batch_verdicts = measure(
        lambda: run_yarax_per_batch(source, files, batch), repeat, n
    )
    once, once_verdicts = measure(
        lambda: run_yarax_once(submitted, files), repeat, n
    )
    diffs = sum(
        1
        for path in files
        if not lib_verdicts[path]
        == batch_verdicts[path]
        == once_verdicts[path]
    )
    return (
        f"| {rules_total} | {lib:.0f} | {per_batch:.0f} | {once:.0f} "
        f"| {once / lib:.1f}x | {once / per_batch:.1f}x "
        f"| {submitted.seconds * 1000:.0f} ms | {load_ms:.1f} ms "
        f"| {diffs} |"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").split("\n")[0]
    )
    parser.add_argument("--rules", help="directory with .yar files")
    parser.add_argument("--files", default="/usr/lib")
    parser.add_argument("--nrules", default="1,300,0", help="0 means all")
    parser.add_argument("--nfiles", type=int, default=500)
    parser.add_argument("--max-size", type=int, default=4 << 20)
    parser.add_argument("--batch", type=int, default=50)
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()

    files = pick_files(args.files, args.nfiles, args.max_size)
    total = 0
    for path in files:
        total += len(yarax.read_file(path))
    print(
        f"{len(files)} files, {total / 2**20:.1f} MiB, "
        f"batch {args.batch}, median of {args.repeat}, "
        f"yara-x {yarax.engine_version()}, yara-python {yara.__version__}"
    )
    print(
        "| rules | libyara | yarax per batch | yarax once | once vs "
        "libyara | once vs per batch | compile at submit | artifact load "
        "| verdict diffs |"
    )
    print("|---|---|---|---|---|---|---|---|---|")
    for count in [int(n) for n in args.nrules.split(",")]:
        if args.rules:
            source = load_rules(args.rules, count)
        else:
            source = synthetic_rules(count or 1500)
        print(bench_pack(source, files, args.batch, args.repeat), flush=True)


if __name__ == "__main__":
    main()
