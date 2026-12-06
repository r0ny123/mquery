#!/usr/bin/python3

import argparse
import hashlib
import time
import requests
import os


class OutputSettings:
    def __init__(self):
        self.print_hash = True
        self.print_matches = False
        self.print_filenames = False
        self.save_to_directory = None


def query(mquery_server: str, yara_rule: str) -> str:
    """Queries mquery server and returns a new job ID."""
    res = requests.post(
        f"{mquery_server}/api/query",
        json={
            "method": "query",
            "raw_yara": yara_rule,
            "taint": None,
        },
    ).json()
    if "error" in res:
        raise RuntimeError("Query error: " + res["error"])

    return res["query_hash"]


def is_legacy_missing_parameter(r: requests.Response) -> bool:
    """Whether a 422 is an old server saying `file_path` is required."""
    try:
        detail = r.json()["detail"]
        return any(
            "missing" in str(d["type"]) and d["loc"][-1] == "file_path"
            for d in detail
        )
    except (ValueError, KeyError, TypeError, IndexError):
        return False


def download_match(
    mquery_server: str, job_id: str, offset: int, match: dict
) -> bytes:
    sha256 = match["meta"]["sha256"]["display_text"]
    r = None
    if "id" in match:
        r = requests.get(
            f"{mquery_server}/api/download",
            {"job_id": job_id, "match_id": match["id"]},
        )
    if r is None or (r.status_code == 422 and is_legacy_missing_parameter(r)):
        r = requests.get(
            f"{mquery_server}/api/download",
            {
                "job_id": job_id,
                "ordinal": offset,
                "file_path": match["file"],
            },
        )
    r.raise_for_status()
    if hashlib.sha256(r.content).hexdigest() != sha256:
        raise RuntimeError(f"Downloaded file does not match {sha256}")
    return r.content


def process_job(
    mquery_server: str, job_id: str, output: OutputSettings
) -> None:
    offset = 0

    while True:
        MAX_SAMPLES = 50
        out = requests.get(
            f"{mquery_server}/api/matches/{job_id}",
            {"offset": offset, "limit": MAX_SAMPLES},
        ).json()

        if "error" in out:
            raise RuntimeError(out["error"])

        matches = out["matches"]
        for match in matches:
            sha256 = match["meta"]["sha256"]["display_text"]
            line = sha256

            file_path = match["file"]
            if output.print_filenames:
                line += f" {file_path}"

            if output.print_matches:
                for matched_rule in match["matches"]:
                    line += f" {matched_rule}"

            print(line)

            if output.save_to_directory is not None:
                data = download_match(mquery_server, job_id, offset, match)
                with open(
                    f"{output.save_to_directory}/{sha256}", "wb"
                ) as outf:
                    outf.write(data)

            offset += 1

        FINISHED_STATES = ["cancelled", "done"]
        if not matches:
            if out["job"]["status"] in FINISHED_STATES:
                break

            time.sleep(1.0)


def main():
    parser = argparse.ArgumentParser(description="")

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--yara", help="Yara rule to use for query")
    group.add_argument("--job", help="Job ID to print or download")

    parser.add_argument(
        "--mquery",
        default="http://localhost",
        help="Change mquery server address",
    )
    parser.add_argument(
        "--print-filenames",
        default=False,
        action="store_true",
        help="Print matched filenames",
    )
    parser.add_argument(
        "--print-matches",
        default=False,
        action="store_true",
        help="Print matched rules",
    )
    parser.add_argument(
        "--save",
        default=None,
        help="Download matched samples to the provided directory",
    )

    args = parser.parse_args()
    output = OutputSettings()
    output.print_filenames = args.print_filenames
    output.print_matches = args.print_matches
    output.save_to_directory = args.save

    if args.save is not None:
        os.makedirs(args.save, exist_ok=True)

    if args.yara:
        with open(args.yara, "r") as f:
            yara_rule = f.read()
        job_id = query(args.mquery, yara_rule)
    else:
        job_id = args.job

    process_job(args.mquery, job_id, output)


if __name__ == "__main__":
    main()
