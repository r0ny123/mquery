"""Compare canaries against deliberately narrowed copies of signator plans.

The index sees only query IR. YARA-X scans the original rules and sample
bytes. All mutations are local to this benchmark.
"""

import argparse
import gc
import hashlib
import json
import random
import shutil
import sys
import time
from collections import defaultdict
from itertools import batched, cycle, islice
from pathlib import Path

import ursadb_coverage as coverage
from check import compile_yx, scanner, yx2ursa_backend

# The benchmark also runs directly from a checkout without installing mquery.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from src.lib.canaryplan import SIZE_STEP, relax, threshold  # noqa: E402


MUTATIONS = ("extra gram", "shifted gram", "dropped branch", "size", "wide")
MIN_EFFECTIVE = 10
MAX_ATTEMPTS = 2000
MUTATION_BATCH = 50
UNIFORM_DENOMINATOR = 368  # 50,000 files out of 18.4 million
NEAR_SPAN = 256
CHUNK_BYTES = 4096


def nodes(query, path=()):
    if query == "all":
        return
    yield path, query
    for key in ("and", "or", "of"):
        for i, part in enumerate(query.get(key, ())):
            yield from nodes(part, (*path, key, i))
    if "near" in query:
        yield from nodes(query["near"], (*path, "near"))


def replace(query, path, value):
    if not path:
        return value
    key, *rest = path
    out = query.copy()
    out[key] = replace(query[key], rest, value)
    return out


def dropped_branch(node, rng):
    if "or" in node:
        parts = node["or"].copy()
        del parts[rng.randrange(len(parts))]
        return {"or": parts} if len(parts) > 1 else parts[0]
    # k of (x, rest) means (x AND k-1 of rest) OR (k of rest).
    # Drop the x branch. The surviving branch still needs k matches.
    parts = node["of"].copy()
    del parts[rng.randrange(len(parts))]
    return threshold(node["min"], parts)


def sites(query, kind):
    for path, node in nodes(query):
        if kind == "dropped branch":
            if len(node.get("or", ())) >= 2 or (
                "min" in node and node["min"] < len(node["of"])
            ):
                yield path, node
        elif kind == "size":
            if node.get("filesize_lt", 0) > 0:
                yield path, node
        elif len(node.get("lit", "")) >= 8:
            yield path, node


def mutate(node, kind, rng):
    if kind == "dropped branch":
        return dropped_branch(node, rng)
    if kind == "size":
        return {"filesize_lt": max(0, node["filesize_lt"] - SIZE_STEP)}
    data = bytes.fromhex(node["lit"])
    if kind == "extra gram":
        extra = rng.randbytes(4)
    elif kind == "shifted gram":
        # Shift the last 4-gram one byte past the literal, with a zero fill.
        extra = data[-3:] + b"\x00"
    elif kind == "wide":
        # Signator uses hex, so simulate mistakenly requiring a wide version
        # of the first four bytes of an ordinary hex literal.
        extra = b"".join(bytes((byte, 0)) for byte in data[:4])
    else:
        raise ValueError(kind)
    # Keep the original requirements, so the fault can only drop candidates.
    # The extra requirement belongs to this literal when it is relaxed.
    return {"lit": node["lit"], "extra": extra.hex()}


def index_ir(query):
    """Lower a mutated literal to the two requirements ursadb can read. The
    auditor relaxes this faulty plan, as it would a faulty translation."""
    for key, value in query.items() if isinstance(query, dict) else ():
        if key in ("and", "or", "of"):
            return {**query, key: [index_ir(child) for child in value]}
        if key == "near":
            return {**query, key: index_ir(value)}
    if isinstance(query, dict) and "extra" in query:
        return {"and": [{"lit": query["lit"]}, {"lit": query["extra"]}]}
    return query


def make_mutants(plans, positives, seed):
    rng = random.Random(seed)
    eligible = {
        kind: [
            (rid, matches)
            for rid in sorted(positives)
            if (matches := list(sites(plans[rid], kind)))
        ]
        for kind in MUTATIONS
    }
    for kind in cycle(kind for kind in MUTATIONS if eligible[kind]):
        rid, matches = rng.choice(eligible[kind])
        path, node = rng.choice(matches)
        changed = replace(plans[rid], path, mutate(node, kind, rng))
        yield kind, rid, path, changed


def corpus(root, manifest, limit, seed):
    if manifest:
        paths = [
            (root / line.split("\t", 1)[0]).resolve(strict=True)
            for line in manifest.read_text(
                errors="surrogateescape"
            ).splitlines()
            if line
        ]
        files = [(f"malpedia/{p.relative_to(root)}", str(p)) for p in paths]
        if len(set(files)) != len(files):
            raise ValueError("duplicate entries in corpus manifest")
    else:
        files = coverage._corpus_files("malpedia", str(root), limit, seed)
    return sorted(
        (fid, path) for fid, path in files if Path(path).stat().st_size
    )


def batches(sizes, bound, file_ids):
    batch, total = [], 0
    for cid in file_ids:
        size = sizes[cid]
        if batch and total + size > bound:
            yield batch
            batch, total = [], 0
        batch.append(cid)
        total += size
    if batch:
        yield batch


def query_key(query):
    return json.dumps(query, sort_keys=True)


def proposals(plans, positives, seed):
    for kind, rid, path, changed in islice(
        make_mutants(plans, positives, seed), MAX_ATTEMPTS
    ):
        yield kind, rid, path, changed, index_ir(changed)


def planned_queries(plans, positives, seed):
    """Every query the gate can ask: the plan, the mutant and its relaxation
    for each proposal up to the attempt cap."""
    queries = {}
    for _, rid, _, _, bad in proposals(plans, positives, seed):
        for query in (plans[rid], bad, relax(bad)):
            queries.setdefault(query_key(query), query)
    return queries


def answer_queries(files, sizes, args, queries):
    """Candidates of each query, as catalog ids. Segments are built one at a
    time and deleted after use, so scratch space holds only one segment."""
    answers = {key: set() for key in queries}
    listed = []
    for i, batch in enumerate(
        batches(sizes, args.batch_mib * 2**20, range(len(files)))
    ):
        name = f"part{i}"
        index = coverage.UrsadbIndex(args.ursadb, str(args.work), CHUNK_BYTES)
        index.next_id = batch[0] + 1  # catalog ids stay global
        index.index([files[cid][1] for cid in batch], name)
        listed += index.files_of(name)
        cids = {path: cid - 1 for cid, path in index.catalog.items()}
        for key, query in queries.items():
            paths, error = index.candidates(json.dumps(query), [name])
            if error:
                raise RuntimeError(f"{error}: {query}")
            answers[key].update(cids[path] for path in paths)
        shutil.rmtree(index.dir)  # also unmaps the segment before the delete
        del index
        gc.collect()
    if sorted(listed) != sorted(path for _, path in files):
        raise RuntimeError("the index does not list the corpus")
    return answers


def candidates(answers, queries):
    return [answers[query_key(query)] for query in queries]


def scan_order(population, seed):
    order = sorted(population)
    random.Random(seed).shuffle(order)
    return order


def within_budget(order, sizes, budget):
    for cid in order:
        if sizes[cid] <= budget:
            yield cid
            budget -= sizes[cid]


def audit(order, files, outcomes, unit, rid, timeout):
    rules = compile_yx(unit.src)
    spent, first = 0, None
    for cid in order:
        fid, path = files[cid]
        data = Path(path).read_bytes()
        row = outcomes[fid]
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise RuntimeError(f"sample changed after truth scan: {fid}")
        engine = scanner(rules, data)
        engine.set_timeout(timeout)
        hit = any(
            unit.rid(r.identifier) == rid
            for r in engine.scan(data).matching_rules
        )
        if hit != (rid in row["hits"]):
            raise RuntimeError(f"audit disagrees with truth: {rid}, {fid}")
        spent += len(data)
        if hit and first is None:
            first = {"file": fid, "sha256": row["sha256"], "bytes": spent}
    return {"bytes_scanned": spent, "first_hit": first}


def find_effective(index, plans, positives, args):
    counts = {kind: {"generated": 0, "effective": 0} for kind in MUTATIONS}
    seen, effective = set(), []
    attempts = 0
    for batch in batched(
        proposals(plans, positives, args.seed), MUTATION_BATCH
    ):
        pending, queries = [], []
        for kind, rid, path, changed, bad in batch:
            attempts += 1
            key = (rid, json.dumps(bad, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            counts[kind]["generated"] += 1
            pending.append((attempts, kind, rid, path, changed, bad))
            queries.extend((plans[rid], bad))
        if not pending:
            continue

        answers = iter(candidates(index, queries))
        for attempt, kind, rid, path, changed, bad in pending:
            original, real = next(answers), next(answers)
            if not positives[rid] <= original:
                raise RuntimeError(f"unmutated plan misses a true pair: {rid}")
            if not real <= original:
                raise RuntimeError(
                    f"candidate containment failed for {kind}: {rid}"
                )
            if lost := positives[rid] - real:
                counts[kind]["effective"] += 1
                effective.append(
                    (attempt, kind, rid, path, bad, relax(bad), lost)
                )
        print(
            f"  {attempts} proposals, {len(effective)} effective mutants",
            flush=True,
        )
        if len(effective) >= MIN_EFFECTIVE:
            break
    return effective, counts, attempts


def true_pairs(files, outcomes):
    positives = defaultdict(set)
    for cid, (fid, _) in enumerate(files):
        for rid in outcomes[fid]["hits"]:
            positives[rid].add(cid)
    return positives


def compare(index, files, outcomes, units, plans, args):
    positives = true_pairs(files, outcomes)
    sizes = [outcomes[fid]["size"] for fid, _ in files]
    mutants, counts, attempts = find_effective(index, plans, positives, args)
    if not mutants:
        return [], counts, attempts
    queries = [
        q
        for _, _, rid, _, bad, relaxed, _ in mutants
        for q in (plans[rid], bad, relaxed)
    ]
    population = range(len(files))
    answers = iter(candidates(index, queries))
    rows = []
    for attempt, kind, rid, path, bad, relaxed, lost in mutants:
        original, real, broad = next(answers), next(answers), next(answers)
        if not positives[rid] <= original:
            raise RuntimeError(f"unmutated plan misses a true pair: {rid}")
        if not real <= original or not real <= broad:
            raise RuntimeError(
                f"candidate containment failed for {kind}: {rid}"
            )
        if lost != positives[rid] - real:
            raise RuntimeError(
                f"screen and corpus disagree on lost pairs: {rid}"
            )
        excluded = set(population) - real
        near_misses = broad - real
        uniform = scan_order(excluded, args.seed + attempt - 1)[
            : round(len(excluded) / UNIFORM_DENOMINATOR)
        ]
        budget = sum(sizes[cid] for cid in uniform)
        targeted = within_budget(
            scan_order(near_misses, args.seed + attempt - 1), sizes, budget
        )
        unit = units[rid]
        rows.append(
            {
                "attempt": attempt,
                "kind": kind,
                "rule": rid,
                "mutation_path": path,
                "mutated_plan": bad,
                "relaxed_plan": relaxed,
                "true_pairs": len(positives[rid]),
                "lost": len(lost),
                "excluded": len(excluded),
                "relaxed_minus_real": len(near_misses),
                "lost_in_relaxed": len(lost & near_misses),
                "uniform_draws": len(uniform),
                "byte_budget": budget,
                "uniform": audit(
                    uniform, files, outcomes, unit, rid, args.timeout
                ),
                "relaxed": audit(
                    targeted, files, outcomes, unit, rid, args.timeout
                ),
            }
        )
    return rows, counts, attempts


def run(args):
    started = time.perf_counter()
    files = corpus(args.corpus.resolve(), args.manifest, args.limit, args.seed)
    if not files:
        raise ValueError("empty corpus")
    if (
        not args.any_yara_x
        and coverage.yara_version() != coverage.pinned_yara_version()
    ):
        raise ValueError(f"unexpected YARA-X build: {coverage.yara_version()}")
    report = coverage.Coverage("canary gate")
    units, rejected, empty = coverage.accept(
        coverage.read_rule_set("signator", str(args.rules)), report
    )
    if rejected or empty or report.n_failures() or not units:
        raise ValueError(f"rule set failed to compile: {rejected=}, {empty=}")
    by_rule = {rid: u for u in units for rid in u.public}
    translated, _ = coverage.translate(
        units, yx2ursa_backend("module", near=NEAR_SPAN), report
    )
    if report.n_failures() or set(translated) != set(by_rule):
        report.print()
        raise RuntimeError("translation failed")
    plans = {
        rid: json.loads(q["yx2ursa combined"]) for rid, q in translated.items()
    }
    ledger = str(args.work / "scan.jsonl")
    coverage.scan(
        files, units, ledger, args.workers, args.timeout, str(args.work)
    )
    digest = coverage.ruleset_digest(units)
    outcomes = coverage.check_ledger(
        coverage.read_ledger(ledger), dict(files), digest, set(by_rule), report
    )
    if report.n_failures():
        report.print()
        raise RuntimeError("incomplete reference scan")
    pairs = sum(len(row["hits"]) for row in outcomes.values())
    print(
        f"{len(files)} files, {len(by_rule)} rules, {pairs} true pairs",
        flush=True,
    )
    sizes = [outcomes[fid]["size"] for fid, _ in files]
    queries = planned_queries(plans, true_pairs(files, outcomes), args.seed)
    index = answer_queries(files, sizes, args, queries)
    rows, counts, attempts = compare(
        index, files, outcomes, by_rule, plans, args
    )
    found = {
        arm: sum(row[arm]["first_hit"] is not None for row in rows)
        for arm in ("uniform", "relaxed")
    }
    generated = sum(count["generated"] for count in counts.values())
    effective = len(rows)
    cap_hit = attempts == MAX_ATTEMPTS
    passes = (
        effective >= MIN_EFFECTIVE
        and found["relaxed"] > 0
        and found["relaxed"] >= 5 * found["uniform"]
    )
    result = {
        "files": len(files),
        "rules": len(by_rule),
        "true_pairs": pairs,
        "yara_x": coverage.yara_version(),
        "corpus_bytes": sum(row["size"] for row in outcomes.values()),
        "corpus_digest": hashlib.sha256(
            json.dumps(
                [(fid, outcomes[fid]["sha256"]) for fid, _ in files]
            ).encode()
        ).hexdigest(),
        "ruleset_digest": digest,
        "seed": args.seed,
        "size_step": SIZE_STEP,
        "near_span": NEAR_SPAN,
        "chunk_bytes": CHUNK_BYTES,
        "found": found,
        "attempts": attempts,
        "attempt_cap": MAX_ATTEMPTS,
        "cap_hit": cap_hit,
        "minimum_effective": MIN_EFFECTIVE,
        "mutants_generated": generated,
        "mutants_with_misses": effective,
        "by_family": counts,
        "passes": passes,
        "wall_seconds": round(time.perf_counter() - started, 2),
        "mutants": rows,
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(
        f"mutants with misses: {effective}/{generated}; "
        f"attempts: {attempts}/{MAX_ATTEMPTS}; cap hit: {cap_hit}; "
        f"found: {found}; {'PASS' if passes else 'KILL'}"
    )
    return 0 if passes else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--ursadb", required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--any-yara-x", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--batch-mib", type=int, default=256)
    args = parser.parse_args()
    if min(args.workers, args.timeout, args.batch_mib) < 1 or (
        args.limit is not None and args.limit < 1
    ):
        parser.error("workers, timeout, batch-mib, and limit must be positive")
    args.work.mkdir(parents=True, exist_ok=True)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
