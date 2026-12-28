"""Command-line interface for mquery hunts, livehunt rules and the rule
library."""

import argparse
from collections.abc import Sequence
import hashlib
import json
from math import isfinite
import os
from pathlib import Path
import sys
from typing import Any, NoReturn

import httpx

from .client import Client, WaitTimeout


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _seconds(value: str) -> float:
    seconds = float(value)
    if not isfinite(seconds) or seconds < 0:
        raise argparse.ArgumentTypeError(
            "expected nonnegative, finite seconds"
        )
    return seconds


def _hunt(client: Client, args: argparse.Namespace, rule: str) -> int:
    job_id = client.submit(
        rule,
        options={
            "force_slow_queries": args.force_slow_queries,
            "full_run": args.full_run,
        },
    )
    result: dict[str, object] = {"id": job_id, "status": "submitted"}
    if args.wait:
        try:
            result.update(client.wait(job_id, timeout=args.timeout))
        except WaitTimeout as exc:
            result.update(exc.job or {})
            print(exc, file=sys.stderr)
    print(json.dumps(result) if args.json else job_id)
    return 2 if args.wait and result["status"] != "done" else 0


def _quick(client: Client, args: argparse.Namespace) -> int:
    flags = {f: getattr(args, f) for f in ("ascii", "wide", "nocase")}
    rule = client.quick(args.kind, args.value, **flags)["rule"]
    print(rule, file=sys.stderr)
    return _hunt(client, args, rule)


RULE_FILES = (".yar", ".yara")


def _rule_files(path: Path) -> dict[str, str]:
    """Rule sources by name from a rule file, or the rule files of a
    directory (not through links) by their paths in it."""
    if not path.is_dir():
        return {path.stem: path.read_text(encoding="utf-8")}
    found = {}
    for top, _, names in os.walk(path):
        for name in sorted(names):
            file = Path(top, name)
            if file.suffix in RULE_FILES and not file.is_symlink():
                key = file.relative_to(path).as_posix()
                found[key] = file.read_text(encoding="utf-8")
    return found


def _library(client: Client, args: argparse.Namespace) -> Any:
    if args.action == "ls":
        return client.library()
    if args.action == "log":
        return client.library_log(args.rule_id)
    if args.action == "import":
        return client.library_import(_rule_files(args.path), args.tag)
    if args.action == "source":
        return client.library_add_source(
            name=args.name,
            url=args.url,
            branch=args.branch,
            glob=args.glob,
            interval=args.interval,
        )
    if args.action == "rm-source":
        return client.library_remove_source(args.source_id)
    return client.library_sync(args.source_id)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _save(client: Client, job_id: str, match: Any, folder: Path) -> None:
    """Download the sample of `match`, named by its sha256, unless an
    earlier match or run saved it."""
    sha256 = match["meta"]["sha256"]["display_text"]
    target = folder / sha256
    if target.exists() and _sha256(target.read_bytes()) == sha256:
        return
    data = client.download(job_id, match["id"])
    if _sha256(data) != sha256:
        raise ValueError(f"Downloaded file of match {match['id']} changed")
    part = folder / f"{sha256}.part"
    part.write_bytes(data)
    part.replace(target)


def _matches(client: Client, args: argparse.Namespace) -> int:
    if args.save:
        args.save.mkdir(parents=True, exist_ok=True)
    # Read the status first: a job that finishes while its matches are read
    # may have found more of them after the last page.
    get = client.wait if args.wait else client.job
    status = get(args.job_id)["status"]
    for match in client.matches(args.job_id):
        print(json.dumps(match), flush=True)
        if args.save:
            _save(client, args.job_id, match, args.save)
    return 0 if status == "done" else 2


def _check(client: Client, args: argparse.Namespace) -> int:
    rule = args.rule.read_text(encoding="utf-8")
    found = client.check(rule, family_group=args.family)
    parts = [found, *map(found.get, ("index", "goodware", "family"))]
    parts = [part for part in parts if part]
    if args.json:
        print(json.dumps(found))
    else:
        for part in parts:
            if "text" in part:
                print(part["text"])
            if "job" in part:
                print(f"Why a file was missed: mquery why {part['job']} FILE")
    if args.fail_on_hits and (found.get("goodware") or {}).get("matched"):
        return 1
    return 2 if any(part.get("complete") is False for part in parts) else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _Parser(prog="mquery", description=__doc__)
    parser.add_argument(
        "--url",
        default=os.environ.get("MQUERY_URL", "http://localhost"),
        help="server URL (defaults to MQUERY_URL or http://localhost)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    hunt = commands.add_parser("hunt", help="submit a YARA hunt")
    hunt.add_argument("rule", type=Path)
    quick = commands.add_parser(
        "quick",
        help="hunt for a hex string, a text or a file hash",
        description="Hunt with the rule the server makes for the value "
        "(printed to stderr). The first search for each kind of hash scans "
        "every file, which needs --force-slow-queries.",
    )
    quick.add_argument("kind", choices=["hex", "text", "hash"])
    quick.add_argument("value")
    for flag in ("ascii", "wide", "nocase"):
        quick.add_argument(f"--{flag}", action="store_true", help="for text")
    for command in (hunt, quick):
        command.add_argument("--wait", action="store_true")
        command.add_argument(
            "--timeout", type=_seconds, help="polling limit in seconds"
        )
        command.add_argument("--json", action="store_true")
        command.add_argument("--force-slow-queries", action="store_true")
        command.add_argument("--full-run", action="store_true")

    check = commands.add_parser(
        "check", help="count a rule's goodware hits and family matches"
    )
    check.add_argument("rule", type=Path)
    check.add_argument(
        "--family", help="worker groups (comma-separated) it should match"
    )
    check.add_argument("--json", action="store_true")
    check.add_argument(
        "--fail-on-hits", action="store_true", help="exit 1 on goodware hits"
    )

    matches = commands.add_parser("matches", help="list matches as JSON lines")
    matches.add_argument("job_id")
    matches.add_argument(
        "--wait", action="store_true", help="list them once the hunt is over"
    )
    matches.add_argument(
        "--save", type=Path, metavar="DIR", help="also download the samples"
    )

    why = commands.add_parser(
        "why", help="explain why a job matched a file, or did not"
    )
    why.add_argument("job_id")
    why.add_argument("file", help="catalog id, sha256 or path")
    export = commands.add_parser("export", help="export matches to stdout")
    export.add_argument("job_id")
    export.add_argument(
        "--format", choices=("csv", "jsonl", "stix", "misp"), default="csv"
    )
    export.add_argument(
        "--keep",
        action="append",
        default=[],
        metavar="FACET=VALUE",
        help="keep matches with this size, type, rule or tag",
    )

    live = commands.add_parser("live", help="manage livehunt rules")
    live_commands = live.add_subparsers(dest="action", required=True)
    add = live_commands.add_parser("add", help="add a livehunt rule")
    add.add_argument("rule", type=Path)
    add.add_argument(
        "--name", help="rule set name (defaults to the file stem)"
    )
    live_commands.add_parser("ls", help="list livehunt rules as JSON")
    keep = live_commands.add_parser("keep", help="keep a done hunt live")
    keep.add_argument("job_id")
    keep.add_argument("--off", action="store_true", help="stop keeping it")
    for command in (add, keep):
        command.add_argument(
            "--webhook", help="http(s) URL to POST new matches to"
        )
    diff = live_commands.add_parser(
        "diff", help="what the last pass of a hunt kept live found, as JSON"
    )
    diff.add_argument("job_id")
    library = commands.add_parser("library", help="manage the rule library")
    lib = library.add_subparsers(dest="action", required=True)
    lib.add_parser("ls", help="list rule sets and git sources as JSON")
    lib.add_parser("log", help="a rule set's history").add_argument(
        "rule_id", type=int
    )
    lib.add_parser("sync", help="sync a git source soon (admin)").add_argument(
        "source_id", type=int
    )
    lib.add_parser(
        "rm-source", help="delete a git source and its rule sets (admin)"
    ).add_argument("source_id", type=int)
    imp = lib.add_parser(
        "import", help="add or update rule sets from a rule file or directory"
    )
    imp.add_argument("path", type=Path)
    imp.add_argument("--tag", action="append", help="tag them (repeatable)")
    source = lib.add_parser("source", help="add a git source (admin)")
    source.add_argument("name")
    source.add_argument("url", help="https URL of the repository")
    source.add_argument("--branch", default="main", help="or a commit")
    source.add_argument("--glob", default="*.yar", help="of file paths")
    source.add_argument(
        "--interval", type=int, default=86400, help="seconds between syncs"
    )
    args = parser.parse_args(argv)
    hunting = args.command in ("hunt", "quick")
    if hunting and args.timeout is not None and not args.wait:
        parser.error("--timeout requires --wait")

    try:
        with Client(args.url, token=os.environ.get("MQUERY_TOKEN")) as client:
            if args.command == "hunt":
                return _hunt(
                    client, args, args.rule.read_text(encoding="utf-8")
                )
            if args.command == "quick":
                return _quick(client, args)
            if args.command == "check":
                return _check(client, args)
            if args.command == "matches":
                return _matches(client, args)
            if args.command == "why":
                print(json.dumps(client.explain(args.job_id, args.file)))
                return 0
            if args.command == "export":
                keep = dict(k.partition("=")[::2] for k in args.keep)
                for chunk in client.export(args.job_id, args.format, keep):
                    sys.stdout.buffer.write(chunk)
                return 0
            if args.command == "library":
                result = _library(client, args)
                if result is not None:
                    print(json.dumps(result))
            elif args.action == "keep":
                client.keep_live(args.job_id, not args.off, args.webhook)
            elif args.action == "diff":
                print(json.dumps(client.diff(args.job_id)))
            elif args.action == "add":
                rule = client.live_add(
                    args.rule.read_text(encoding="utf-8"),
                    name=args.name or args.rule.stem,
                    webhook=args.webhook,
                )
                print(rule["id"])
            else:
                print(json.dumps(client.live_list()))
    except KeyboardInterrupt:
        return 130
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        print(f"mquery: {exc}", file=sys.stderr)
        return 1
    return 0
