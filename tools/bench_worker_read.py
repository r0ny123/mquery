"""Compare single-worker scan I/O. Run with python -m tools.bench_worker_read."""

import argparse
from contextlib import contextmanager
import hashlib
from itertools import islice
from pathlib import Path
import random
from statistics import median
from time import perf_counter

from src import scanworker
from src.lib import yarax
from src.plugins import PluginManager

RULE = """
rule marker {
    strings:
        $a = "mquery benchmark marker 962b97b3"
    condition:
        $a
}
"""


@contextmanager
def buffered(path, max_size, stored):
    yield yarax.read_file(path, max_size, stored=stored)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--mode", choices=("read", "mmap"), required=True)
    parser.add_argument("--limit", type=int, default=1500)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--rules", type=Path)
    args = parser.parse_args()
    if args.limit < 1 or args.repeat < 1:
        parser.error("--limit and --repeat must be positive")

    paths = sorted(
        path for path in args.directory.rglob("*") if path.is_file()
    )
    random.Random(0).shuffle(paths)
    paths = list(
        islice((path for path in paths if path.is_file()), args.limit)
    )
    if not paths:
        parser.error("no files found")

    if args.mode == "read":
        yarax.scan_file = buffered
        yarax.prefetch_file = lambda path, max_size: None

    rules = args.rules.read_text() if args.rules else RULE
    job = scanworker.ScanJob("benchmark", rules, 0)
    db = scanworker.Database()
    state = scanworker.ProcessState(db, plugins=PluginManager("", db))
    files = [str(path) for path in paths]
    batches = [files[i : i + 128] for i in range(0, len(files), 128)]
    total_bytes = sum(path.stat().st_size for path in paths)
    # Load the rules before starting the clock.
    scanworker.scan_batch(state, job, [], {})

    rates, cpu_times = [], []
    for _ in range(args.repeat):
        digest = hashlib.sha256()
        cpu_ns = 0
        started = perf_counter()
        for batch in batches:
            results, error = scanworker.scan_batch(state, job, batch, {})
            if error is not None or any(
                not out.is_verdict for _, out, _ in results
            ):
                raise RuntimeError(error or "a file had no verdict")
            cpu_ns += state.slot.cpu_ns.value
            digest.update(repr(results).encode("utf-8"))
        rates.append(len(files) / (perf_counter() - started))
        cpu_times.append(cpu_ns / 1e9)
        print(
            f"{rates[-1]:.1f} files/s, {cpu_times[-1]:.3f} CPU s, "
            f"outcome digest {digest.hexdigest()}",
            flush=True,
        )
    print(
        f"{args.mode}, {len(files)} files, {total_bytes / (1 << 20):.1f} MiB, "
        f"median {median(rates):.1f} files/s, "
        f"{median(cpu_times):.3f} CPU s "
        f"({1e3 * median(cpu_times) / len(files):.3f} ms/file)"
    )


if __name__ == "__main__":
    main()
