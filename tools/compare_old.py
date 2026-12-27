#!/usr/bin/env python3
"""Run the same YARA rules on an old mquery (1.5 or later, or a fork of it)
and on this one, and compare the files they match and the time they take.

    python3 tools/compare_old.py --old http://localhost --new http://localhost:8080 \
        --indexed old-files.txt --out results.json rules/*.yar

It only searches: on both servers it adds searches to the job list and
changes nothing else. Python 3.9 or later, standard library only. Tokens for
servers with authentication on come from OLD_TOKEN and NEW_TOKEN.

Exit status: 0 when every search finished without errors and the new server
found every match of the old one, 1 when a match is missing, 2 when a rule
could not be compared in full.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

FINAL = {"done", "cancelled", "failed", "incomplete"}


class Refused(Exception):
    pass


class Server:
    def __init__(self, url, token, old):
        self.url, self.token, self.old = url.rstrip("/"), token, old

    def call(self, path, body=None, method=None):
        request = urllib.request.Request(self.url + path, method=method)
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        if body is not None:
            request.data = json.dumps(body).encode()
            request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=300) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as exc:
            name = "old" if self.old else "new"
            raise Refused(
                f"{name} server, HTTP {exc.code}: {exc.read(2000).decode(errors='replace')}"
            )

    def search(self, rule, timeout):
        body: dict[str, Any] = {
            "raw_yara": rule,
            "method": "query",
            "force_slow_queries": True,
        }
        # The old server wants these. The new one refuses the first, and scans
        # again instead of reusing the last search with the second.
        body.update(
            {"taints": [], "files_limit": 0, "reference": ""}
            if self.old
            else {"full_run": True}
        )
        start = time.monotonic()
        job = self.call("/api/query", body)["query_hash"]
        while True:
            info = self.call(f"/api/job/{job}")
            seconds = time.monotonic() - start
            if info["status"] in FINAL:
                break
            if seconds > timeout:
                self.call(f"/api/job/{job}", method="DELETE")
                raise Refused(f"job {job} cancelled after {timeout} s")
            time.sleep(min(0.02 + seconds / 50, 2))
        # The old server has no fixed order to page by, so ask it for all.
        limit = info["files_matched"] + 1 if self.old else 1000
        files, offset = set(), 0
        while True:
            page = self.call(
                f"/api/matches/{job}?offset={offset}&limit={limit}"
            )["matches"]
            files.update(match["file"] for match in page)
            offset += len(page)
            if len(page) < limit:
                break
        return {
            "job": job,
            "status": info["status"],
            "complete": info["status"] == "done"
            and not info["files_errored"]
            and offset == info["files_matched"]
            # The old server can lose candidates without an error.
            and (
                not self.old or info["files_processed"] >= info["total_files"]
            ),
            "error": info.get("error"),
            "seconds": round(seconds, 3),
            "scanned": info.get("files_processed"),
            "errored": info.get("files_errored"),
            "files": files,
        }

    def why_not(self, job, file):
        try:
            answer = self.call(
                f"/api/job/{job}/explain?file={urllib.parse.quote(file, safe='')}"
            )
            return f"{answer.get('stage')}: {answer.get('reason')}"
        except (Refused, OSError, ValueError) as exc:
            return str(exc)


def compare(rule, old, new, indexed, args):
    runs = {"old": [], "new": []}
    for _ in range(args.repeat):
        for name, server in (("old", old), ("new", new)):
            runs[name].append(server.search(rule, args.timeout))
    # A match that any search of the old server found has to be in every
    # search of the new one.
    before = set.union(*(run["files"] for run in runs["old"]))
    now = min(runs["new"], key=lambda run: len(run["files"] & before))
    missing = sorted(before - now["files"])
    extra = now["files"] - before
    result: dict[str, Any] = {
        "complete": all(run["complete"] for run in runs["old"] + runs["new"]),
        "same": len(before & now["files"]),
        "missing": missing,
        "missing_reasons": {
            file: new.why_not(now["job"], file) for file in missing[:20]
        },
        "extra_count": len(extra),
        "extra_in_old_index": sorted(extra & indexed) if indexed else None,
    }
    for name, tries in runs.items():
        last = tries[-1]
        result[name] = {
            key: last[key]
            for key in ("job", "status", "error", "scanned", "errored")
        }
        result[name]["matches"] = len(last["files"])
        result[name]["seconds"] = [run["seconds"] for run in tries]
    return result


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--old", required=True, metavar="URL")
    parser.add_argument("--new", required=True, metavar="URL")
    parser.add_argument(
        "--indexed",
        metavar="FILE",
        help="paths in the old index, one per line",
    )
    parser.add_argument(
        "--out", metavar="FILE", help="write everything found as JSON"
    )
    parser.add_argument(
        "--repeat",
        type=int,
        choices=range(1, 11),
        metavar="N",
        default=2,
        help="searches per rule file and server (default 2)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3600,
        help="seconds to wait for one search (default 3600)",
    )
    parser.add_argument("rules", nargs="+", metavar="RULE_FILE")
    args = parser.parse_args()
    old = Server(args.old, os.environ.get("OLD_TOKEN"), True)
    new = Server(args.new, os.environ.get("NEW_TOKEN"), False)
    indexed = set()
    if args.indexed:
        with open(
            args.indexed,
            encoding="utf-8",
            errors="surrogateescape",
            newline="\n",
        ) as lines:
            indexed = {line.rstrip("\n") for line in lines}
    results: dict[str, Any] = {}
    verdicts = set()
    for path in args.rules:
        try:
            with open(path, encoding="utf-8") as source:
                result = compare(source.read(), old, new, indexed, args)
        except (Refused, OSError, ValueError) as exc:
            result = {"not_compared": str(exc)}
            verdict = "NOT COMPARED"
            print(f"{verdict} {path}: {exc}")
        else:
            verdict = "ok" if result["complete"] else "UNFINISHED"
            if result["missing"]:
                verdict = "MISSING"
            before, now = result["old"], result["new"]
            print(
                f"{verdict} {path}: "
                f"old {before['matches']} matches in {before['seconds']} s, "
                f"new {now['matches']} in {now['seconds']} s; "
                f"{len(result['missing'])} missing from new, "
                f"{result['extra_count']} only in new; "
                f"files with errors: old {before['errored']}, "
                f"new {now['errored']}"
            )
        results[path] = result
        verdicts.add(verdict)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as out:
                json.dump(results, out, indent=1)
    if "MISSING" in verdicts:
        return 1
    return 0 if verdicts == {"ok"} else 2


if __name__ == "__main__":
    sys.exit(main())
