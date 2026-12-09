"""Measure exact ursadb candidates against YARA-X matches."""

import argparse
import hashlib
import importlib
import json
import math
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any, TypedDict

import yara_x

from .model import Model

RuleKey = tuple[str, str, str]
Ratio = float | str | None


class RuleResult(TypedDict):
    rule: RuleKey
    candidate_count: int
    candidate_bytes: int
    size_eligible_bytes: int
    brute_ratio: Ratio
    size_aware_ratio: Ratio
    true_pairs: int
    misses: list[int]


class EngineResult(TypedDict):
    rule: RuleKey
    misses: list[int]
    extras: list[int]


def read_sources(specs: list[str]) -> dict[tuple[str, str], str]:
    sources = {}
    seen = set()
    for spec in specs:
        label, sep, directory = spec.partition("=")
        root = Path(directory)
        if not sep or not label or not root.is_dir() or label in seen:
            raise ValueError(f"invalid or repeated rule pack: {spec}")
        seen.add(label)
        paths = sorted(
            path
            for path in root.rglob("*")
            if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
        )
        if not paths:
            raise ValueError(f"no rule files in {root}")
        for path in paths:
            sources[label, path.relative_to(root).as_posix()] = (
                path.read_bytes().decode("utf-8")
            )
    return sources


def compile_pack(sources, relaxed_re):
    translator: Any = importlib.import_module("yx2ursa")
    if version("yara-x") != translator.PARSER_VERSION:
        raise ValueError("yx2ursa and YARA-X versions differ")
    compiler = yara_x.Compiler(relaxed_re_syntax=relaxed_re)
    compiler.enable_includes(False)
    declared = set()
    public = {}
    queries = {}
    for i, ((label, path), source) in enumerate(sources.items()):
        ns = str(i)
        compiler.new_namespace(ns)
        try:
            compiler.add_source(source)
        except yara_x.CompileError as exc:
            raise ValueError(f"{label}/{path}: {exc}") from exc
        translated = translator.translate(source, relaxed_re=relaxed_re)
        for row in translated["rules"]:
            name = row["rule"]
            if (ns, name) in declared:
                raise ValueError(
                    f"duplicate translated rule {label}/{path}/{name}"
                )
            declared.add((ns, name))
            if not row["private"]:
                public[ns, name] = (label, path, name)
                queries[label, path, name] = row["ir"]
    compiled = compiler.build()
    actual = {(rule.namespace, rule.identifier) for rule in compiled}
    if actual != declared:
        missing = sorted(actual - declared)
        foreign = sorted(declared - actual)
        raise ValueError(
            f"translator rule list differs: {missing=}, {foreign=}"
        )
    if not queries:
        raise ValueError("no public rules")
    return queries, compiled, public, translator.BUILD_ID


def read_files(manifest: Path) -> list[Path]:
    paths = [
        (manifest.parent / line).resolve(strict=True)
        for line in manifest.read_text(encoding="utf-8").splitlines()
        if line
    ]
    if not paths or len(set(paths)) != len(paths):
        raise ValueError("corpus manifest is empty or repeats a file path")
    for path in paths:
        if not path.is_file():
            raise ValueError(f"not a regular file: {path}")
    return paths


def file_ids(bits: int):
    while bits:
        low = bits & -bits
        yield low.bit_length() - 1
        bits ^= low


def compare_engine(
    path: Path, candidates: dict[RuleKey, int]
) -> list[EngineResult]:
    rows: list[EngineResult] = []
    remaining = set(candidates)
    with path.open(encoding="utf-8") as stream:
        for lineno, line in enumerate(stream, 1):
            try:
                row = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}:{lineno}: {exc}") from exc
            match row:
                case {
                    "rule": [str(pack), str(source), str(rule)],
                    "ids": list(ids),
                }:
                    key = (pack, source, rule)
                case _:
                    raise ValueError(f"{path}:{lineno}: invalid engine row")
            if key not in remaining:
                raise ValueError(
                    f"{path}:{lineno}: duplicate or foreign rule {key!r}"
                )
            if any(type(fid) is not int or fid < 0 for fid in ids):
                raise ValueError(f"{path}:{lineno}: invalid engine file ID")
            remaining.remove(key)
            model_ids = set(file_ids(candidates[key]))
            engine_ids = set(ids)
            rows.append(
                {
                    "rule": key,
                    "misses": sorted(model_ids - engine_ids),
                    "extras": sorted(engine_ids - model_ids),
                }
            )
    if remaining:
        raise ValueError(f"{path}: missing {len(remaining)} engine rules")
    return rows


def collect_truth(outcomes, nfiles: int, rule_keys):
    seen = set()
    truth = {}
    for fid, hits in outcomes:
        if not 0 <= fid < nfiles or fid in seen:
            raise ValueError(f"duplicate or foreign truth file ID {fid}")
        seen.add(fid)
        if len(hits) != len(set(hits)):
            raise ValueError(f"duplicate truth match on file {fid}")
        for key in hits:
            if key not in rule_keys:
                raise ValueError(f"foreign truth rule {key!r} on file {fid}")
            truth[key] = truth.get(key, 0) | (1 << fid)
    if len(seen) != nfiles:
        raise ValueError(f"missing truth for {nfiles - len(seen)} files")
    return truth


def ratio(brute: int, candidate: int) -> Ratio:
    if candidate:
        return brute / candidate
    return "inf" if brute else None


def percentiles(values):
    ordered = sorted((v for v in values if v is not None), key=float)
    return {
        f"p{p}": ordered[math.ceil(len(ordered) * p / 100) - 1]
        if ordered
        else None
        for p in (50, 90, 99)
    }


def make_report(model: Model, truth, keep_candidates: bool):
    total = sum(model.sizes)
    all_files = model.all_files

    def bytes_for(bits):
        if bits == all_files:
            return total
        return sum(model.sizes[fid] for fid in file_ids(bits))

    rows: list[RuleResult] = []
    dumps = {}
    seen = set()
    for key, candidates, gate in sorted(model.results()):
        if key in seen or key not in model.queries:
            raise ValueError(f"duplicate or foreign model rule {key!r}")
        seen.add(key)
        if gate & ~all_files or candidates & ~gate:
            raise ValueError(
                f"invalid candidate or size gate mask for {key!r}"
            )
        hits = truth.get(key, 0)
        candidate_bytes = bytes_for(candidates)
        gate_bytes = bytes_for(gate)
        rows.append(
            {
                "rule": key,
                "candidate_count": candidates.bit_count(),
                "candidate_bytes": candidate_bytes,
                "size_eligible_bytes": gate_bytes,
                "brute_ratio": ratio(total, candidate_bytes),
                "size_aware_ratio": ratio(gate_bytes, candidate_bytes),
                "true_pairs": hits.bit_count(),
                "misses": list(file_ids(hits & ~candidates)),
            }
        )
        if keep_candidates:
            dumps[key] = candidates
    if seen != model.queries.keys():
        raise ValueError(
            f"missing model results for {len(model.queries) - len(seen)} rules"
        )
    candidate_bytes = sum(row["candidate_bytes"] for row in rows)
    eligible_bytes = sum(row["size_eligible_bytes"] for row in rows)
    zero_match_rules = [row["rule"] for row in rows if not row["true_pairs"]]
    metrics = (
        "candidate_count",
        "candidate_bytes",
        "brute_ratio",
        "size_aware_ratio",
    )
    worst = sorted(
        rows,
        key=lambda row: (
            -row["candidate_bytes"],
            -row["candidate_count"],
            row["rule"],
        ),
    )[:50]
    summary = {
        "model": "g4+w4+g3",
        "files": len(model.sizes),
        "corpus_bytes": total,
        "rules": len(rows),
        "candidate_count": sum(row["candidate_count"] for row in rows),
        "candidate_bytes": candidate_bytes,
        "brute_bytes": total * len(rows),
        "size_eligible_bytes": eligible_bytes,
        "brute_ratio": ratio(total * len(rows), candidate_bytes),
        "size_aware_ratio": ratio(eligible_bytes, candidate_bytes),
        "true_pairs": sum(row["true_pairs"] for row in rows),
        "zero_match_count": len(zero_match_rules),
        "zero_match_rules": zero_match_rules,
        "misses": sum(len(row["misses"]) for row in rows),
        "percentiles": {
            metric: percentiles(row[metric] for row in rows)
            for metric in metrics
        },
        "worst_rules": worst,
    }
    return summary, rows, dumps


def write_jsonl(path: Path, rows):
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")


def run(args):
    files = read_files(args.files)
    queries, compiled, public, build_id = compile_pack(
        read_sources(args.rules), args.relaxed_re
    )
    scanner = yara_x.Scanner(compiled)
    scanner.set_timeout(args.timeout)
    model = Model(queries)
    outcomes = []
    file_rows = []
    for fid, path in enumerate(files):
        data = path.read_bytes()
        try:
            hits = [
                public[match.namespace, match.identifier]
                for match in scanner.scan(data).matching_rules
            ]
        except (yara_x.ScanError, yara_x.TimeoutError, KeyError) as exc:
            raise ValueError(
                f"truth failed for file {fid} ({path}): {exc}"
            ) from exc
        model.add(data)
        outcomes.append((fid, hits))
        file_rows.append(
            {
                "id": fid,
                "path": str(path),
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    truth = collect_truth(outcomes, len(files), queries)
    summary, rows, candidates = make_report(
        model, truth, args.dump_candidates or args.compare_engine is not None
    )
    summary.update(yara_x=version("yara-x"), translator=build_id)
    engine_rows = None
    if args.compare_engine is not None:
        engine_rows = compare_engine(args.compare_engine, candidates)
        summary.update(
            engine_misses=sum(len(row["misses"]) for row in engine_rows),
            engine_extras=sum(len(row["extras"]) for row in engine_rows),
        )
    args.out.mkdir(parents=True)
    write_jsonl(args.out / "files.jsonl", file_rows)
    write_jsonl(args.out / "rules.jsonl", rows)
    if args.dump_candidates:
        write_jsonl(
            args.out / "candidates.jsonl",
            (
                {"rule": key, "file_ids": list(file_ids(bits))}
                for key, bits in candidates.items()
            ),
        )
    if engine_rows is not None:
        write_jsonl(args.out / "engine-comparison.jsonl", engine_rows)
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"{summary['rules']} rules, {summary['files']} files, "
        f"{summary['true_pairs']} true pairs, {summary['misses']} misses"
    )
    engine_misses = summary.get("engine_misses", 0)
    engine_extras = summary.get("engine_extras", 0)
    if engine_rows is not None:
        print(
            f"engine comparison: {engine_misses} misses, {engine_extras} extras"
        )
    return int(
        summary["misses"] > 0
        or engine_misses > 0
        or (engine_extras > 0 and not args.allow_extras)
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--rules", action="append", required=True, metavar="LABEL=DIR"
    )
    parser.add_argument(
        "--files", type=Path, required=True, metavar="MANIFEST"
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--dump-candidates", action="store_true")
    parser.add_argument(
        "--compare-engine",
        type=Path,
        metavar="DUMP",
        help="compare ursadb dump-rules JSONL using the same rule keys and file IDs",
    )
    parser.add_argument(
        "--allow-extras",
        action="store_true",
        help="allow extra engine candidates",
    )
    parser.add_argument("--relaxed-re", action="store_true")
    parser.add_argument(
        "--timeout", type=int, default=300, help="scan timeout in seconds"
    )
    args = parser.parse_args(argv)
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if args.allow_extras and args.compare_engine is None:
        parser.error("--allow-extras requires --compare-engine")
    if args.out.exists():
        parser.error("--out must name a new directory")
    try:
        return run(args)
    except (OSError, ValueError, ImportError, AttributeError) as exc:
        print(f"coverage: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
