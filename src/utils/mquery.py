#!/usr/bin/env python3
"""Compatibility entry point for the original mquery script."""

import argparse
from dataclasses import dataclass
import hashlib
import sys
import time
from pathlib import Path
from typing import cast

from mquery_client import Client, Match
from mquery_client.client import is_finished


@dataclass
class OutputSettings:
    print_hash: bool = True
    print_matches: bool = False
    print_filenames: bool = False
    save_to_directory: str | None = None


def _sha256(match: Match) -> str:
    return cast(dict[str, str], match["meta"]["sha256"])["display_text"]


def _download(client: Client, job_id: str, match: Match) -> bytes:
    data = client.download(job_id, match["id"])
    sha256 = _sha256(match)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(f"Downloaded file does not match {sha256}")
    return data


def download_match(server: str, job_id: str, match: Match) -> bytes:
    with Client(server) as client:
        return _download(client, job_id, match)


def query(server: str, yara_rule: str) -> str:
    with Client(server) as client:
        return client.submit(yara_rule)


def process_job(server: str, job_id: str, output: OutputSettings) -> str:
    """Print matches as they arrive and return the final job status."""
    after = None
    with Client(server) as client:
        while True:
            page = client.match_page(job_id, limit=50, after=after)
            for match in page["matches"]:
                sha256 = _sha256(match)
                fields = [sha256]
                if output.print_filenames:
                    fields.append(match["file"])
                if output.print_matches:
                    fields.extend(match["matches"])
                print(" ".join(fields), flush=True)

                if output.save_to_directory is not None:
                    data = _download(client, job_id, match)
                    (Path(output.save_to_directory) / sha256).write_bytes(data)
            if page["next_cursor"] is not None:
                after = page["next_cursor"]
            elif is_finished(page["job"]):
                return page["job"]["status"]
            else:
                time.sleep(1.0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--yara", type=Path, help="YARA rule file")
    source.add_argument("--job", help="job ID to print or download")
    parser.add_argument(
        "--mquery", default="http://localhost", help="server URL"
    )
    parser.add_argument("--print-filenames", action="store_true")
    parser.add_argument("--print-matches", action="store_true")
    parser.add_argument("--save", help="directory for downloaded samples")
    args = parser.parse_args()

    output = OutputSettings(
        print_matches=args.print_matches,
        print_filenames=args.print_filenames,
        save_to_directory=args.save,
    )
    if args.save is not None:
        Path(args.save).mkdir(parents=True, exist_ok=True)
    job_id = (
        query(args.mquery, args.yara.read_text(encoding="utf-8"))
        if args.yara
        else args.job
    )
    status = process_job(args.mquery, job_id, output)
    if status != "done":
        print(f"mquery: job {job_id} is {status}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
