"""Download the pinned SOREL-20M slice into a directory (bytes only, never run).

The public bucket keeps each disarmed sample zlib-compressed under its key.
Each file is checked against the sha256 in sorel_2000.tsv, so every run
indexes the same bytes. Files already there with the right hash are kept.
"""

import argparse
import hashlib
import sys
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BUCKET = "https://sorel-20m.s3.amazonaws.com/09-DEC-2020/binaries/"
LIST = Path(__file__).with_name("sorel_2000.tsv")
MAX_BYTES = 512 << 20  # largest sample taken, compressed or not


def fetch(dest: Path, key: str, digest: str) -> None:
    path = dest / key
    if (
        path.exists()
        and hashlib.sha256(path.read_bytes()).hexdigest() == digest
    ):
        return
    for attempt in range(4):
        try:
            with urllib.request.urlopen(BUCKET + key, timeout=120) as reply:
                data = zlib.decompressobj().decompress(
                    reply.read(MAX_BYTES), MAX_BYTES + 1
                )
            if len(data) > MAX_BYTES:
                sys.exit(f"{key}: larger than {MAX_BYTES} bytes")
            break
        except Exception:
            if attempt == 3:
                raise
    if hashlib.sha256(data).hexdigest() != digest:
        sys.exit(f"{key}: sha256 does not match the pinned list")
    path.write_bytes(data)
    path.chmod(0o444)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--count", type=int, default=1000)
    args = parser.parse_args()
    rows = [line.split() for line in LIST.read_text().splitlines()]
    args.dest.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(16) as pool:
        for _ in pool.map(lambda r: fetch(args.dest, *r), rows[: args.count]):
            pass
    print(f"{min(args.count, len(rows))} samples in {args.dest}")


if __name__ == "__main__":
    main()
