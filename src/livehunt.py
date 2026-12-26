"""Livehunt: a standing search over the catalog.

All enabled rule sets compile into one ruleset version. Each group's
standing job follows the catalog like a search of every file without an
end (see Database._stream), and every file gets one final outcome."""

import base64
import json
import logging
import re
import secrets
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, TypeVar

from sqlalchemy import literal, text
from sqlalchemy.orm import aliased
from sqlmodel import Session, col, select

from . import admission, lanes, reuse, sweep, webhooks
from .lib import yarax
from .lib.paths import decode_path, display_path, encode_path
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.jobdataset import JobDataset, JobDelivery
from .models.livehunt import Livehunt, LivehuntVersion
from .models.match import Match, NewMatch, match_rows
from .workbench import by_id

LIVEHUNT_LOCK = 0x4C48554E  # "LHUN"
_T = TypeVar("_T")
_ZERO_COLS = (
    "files_limit files_in_progress files_processed files_matched "
    "files_errored total_files agents_left datasets_left total_datasets"
).split()
# The worker's own engine, so that sweeps and livehunt don't evict each other.
# An edit of up to this much rule source goes live in a fraction of a second,
# while the full ruleset compiles in the background.
_engine = sweep.Engine(patch_limit=512 * 1024)


class DuplicateRuleError(RuntimeError):
    """Raised when a livehunt rule set name is already taken."""


def _add(session: Session, row: _T) -> _T:
    session.add(row)
    session.flush()
    return row


def _lock(session: Session) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(:k)"), {"k": LIVEHUNT_LOCK}
    )


def _latest(session: Session) -> Optional[LivehuntVersion]:
    q = select(LivehuntVersion).order_by(col(LivehuntVersion.version).desc())
    return session.exec(q.limit(1)).first()


def _number(version: Optional[LivehuntVersion]) -> int:
    return int(version.version or 0) if version else 0


def _enabled(rules: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [r for r in rules.values() if r.get("enabled", True)]


def _new_job(
    session: Session, name: str, owner: str, status: JobStatus
) -> Job:
    return _add(
        session,
        Job(
            id=secrets.token_hex(6).upper(),
            status=status,
            attempt_no=1,
            required_plugins=[],
            raw_yara="",
            lane=lanes.INTERACTIVE,
            livehunt=True,
            last_progress=0,
            rule_name=name,
            rule_author=owner,
            submitted=0,
            reference=name,
            **{k: 0 for k in _ZERO_COLS},  # type: ignore
        ),
    )


def _ensure_group(
    session: Session, agent: AgentGroup, version: int
) -> Livehunt:
    """The group's livehunt row and standing job. A new one starts after
    the group's newest catalog id: older files are for a search."""
    lh = session.exec(
        select(Livehunt).where(Livehunt.agent_group == agent.name)
    ).one_or_none()
    if lh is not None:
        return lh
    start = session.execute(
        text(
            "SELECT coalesce(max(id), 0) + 1 FROM catalogfile"
            " WHERE agent_group = :g"
        ),
        {"g": agent.name},
    ).scalar_one()
    job = _new_job(
        session, f"livehunt:{agent.name}", "mquery", JobStatus.processing
    )
    assert job.internal_id is not None and agent.id is not None
    binding = _add(
        session,
        JobAgent(
            job_id=job.internal_id,
            agent_id=agent.id,
            start_id=start,
            follow=True,
        ),
    )
    assert binding.id is not None
    dataset = _add(
        session,
        JobDataset(
            job_agent_id=binding.id,
            dataset_id="livehunt",
            covered=0,
            stream_next=start - 1,
        ),
    )
    assert dataset.id is not None
    return _add(
        session,
        Livehunt(
            agent_group=agent.name,
            ruleset_version=version,
            job_id=job.internal_id,
            dataset_id=dataset.id,
        ),
    )


def _edit(
    rules: Dict[str, Dict[str, Any]],
    base: int,
    now: int,
    actor: str,
    rule_id: Optional[int] = None,
    name: Optional[str] = None,
    raw_yara: Optional[str] = None,
    enabled: Optional[bool] = None,
    delete: bool = False,
    webhook: Optional[str] = None,
    tags: Optional[List[str]] = None,
    source: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Apply one change to `rules`, in place. Gives the rule set."""
    clean = (name or "").strip()
    taken = {r["name"] for r in rules.values()}
    if tags is not None:
        tags = sorted({t.strip() for t in tags if t.strip()})
    if rule_id is not None:
        entry = (
            rules.pop(str(rule_id), None)
            if delete
            else rules.get(str(rule_id))
        )
        if entry is None:
            raise KeyError(f"Livehunt rule {rule_id} not found")
        if delete:
            return entry
        if clean and clean != entry["name"] and clean in taken:
            raise DuplicateRuleError(f"Rule set {clean!r} already exists")
        new = dict(
            name=clean or None,
            raw_yara=raw_yara,
            enabled=enabled,
            webhook=webhook,
            tags=tags,
            source=source,
        )
        new = {k: v for k, v in new.items() if v is not None}
        if any(entry.get(k, "") != v for k, v in new.items()):
            entry.update(new, updated=now)
        return entry
    if not clean:
        raise ValueError("Rule set name must not be empty")
    if not raw_yara:
        raise yarax.RuleRejected("Empty YARA rule source", [])
    if clean in taken:
        raise DuplicateRuleError(f"Rule set {clean!r} already exists")
    # The id is above the last version's number, and the version that
    # adds it is numbered at least as high (see save_rules). So it is
    # never reused, and neither is its namespace, which says whose a
    # match is.
    nid = base + 1
    entry = {
        "id": nid,
        "name": clean,
        "namespace": f"r{nid}_" + re.sub(r"[^A-Za-z0-9_]", "_", clean),
        "owner": actor,
        "raw_yara": raw_yara,
        "enabled": True if enabled is None else enabled,
        "webhook": webhook or "",
        "tags": tags or [],
        "created": now,
        "updated": now,
    }
    if source:
        entry["source"] = source
    rules[str(nid)] = entry
    return entry


def save_rule(
    db: Any,
    rule_id: Optional[int] = None,
    *,
    actor: str = "anonymous",
    **change,
) -> Tuple[Dict[str, Any], int]:
    """Create, change or delete (`delete=True`) a rule set and publish
    the ruleset version that results, unless nothing changed. Gives the
    rule set and the version. The new matches of a rule set are POSTed to
    its `webhook` ("" for the default, see webhooks.py)."""
    entries, number = save_rules(db, [dict(change, rule_id=rule_id)], actor)
    return entries[0], number


def _why(exc: Exception) -> str:
    """Why a change of a batch failed, for its caller to show: a fixed
    reason, never the exception itself (that is logged)."""
    logging.info("Rule set change left out: %s", exc)
    if isinstance(exc, yarax.RuleRejected):
        return "YARA-X rejects it: check the rule for its errors"
    if isinstance(exc, yarax.CompileTimeout):
        return "It compiles too slowly"
    if isinstance(exc, KeyError):
        return "The rule set was deleted meanwhile"
    if isinstance(exc, DuplicateRuleError):
        return "A rule set has this name"
    return "The rule set needs a name"


def save_rules(
    db: Any,
    changes: Sequence[Dict[str, Any]],
    actor: str = "anonymous",
    failed: Optional[Dict[int, str]] = None,
) -> Tuple[Dict[int, Dict[str, Any]], int]:
    """Apply `changes` (keyword arguments of _edit) in order and publish
    one ruleset version, unless nothing changed. Gives each change's rule
    set, by index, and the version. With `failed`, a change whose rule
    set YARA-X rejects is left out and its error kept there by index."""
    for change in changes:
        raw = change.get("raw_yara")
        if raw is not None and not raw.strip():
            raise yarax.RuleRejected("Empty YARA rule source", [])
    skip: Dict[int, str] = {} if failed is None else failed

    def edit(session: Session):
        latest = _latest(session)
        rules = {
            k: dict(v) for k, v in (latest.rules if latest else {}).items()
        }
        base, now, entries = _number(latest), db._clock(session), {}
        for i, change in enumerate(changes):
            if i in skip:
                continue
            try:
                entries[i] = _edit(rules, base, now, actor, **change)
            except (KeyError, ValueError, DuplicateRuleError) as exc:
                if failed is None:
                    raise
                skip[i] = _why(exc)
                continue
            base += entries[i]["id"] > base
        return latest, rules, entries, base

    def unchecked(i: int, entry: Dict[str, Any], checked) -> bool:
        change = changes[i]
        return (
            not change.get("delete")
            and entry["enabled"]
            and bool(change.get("raw_yara") or change.get("enabled"))
            and entry["raw_yara"] != checked.get(i)
        )

    # Check the changes and compile their rule sets first; apply them
    # under the lock to the newest version, again if a source moved
    # meanwhile.
    checked: Dict[int, str] = {}
    compiled: Dict[int, yarax.Compiled] = {}
    compile_options = admission.options()
    while True:
        with db.session() as session:
            entries = edit(session)[2]
        for i, entry in entries.items():
            if not unchecked(i, entry, checked):
                continue
            # In its own namespace it compiles alone just as it does
            # with others.
            try:
                compiled[i] = admission.compile_bounded(
                    entry["raw_yara"], opts=compile_options
                )
            except (yarax.RuleRejected, yarax.CompileTimeout) as exc:
                if failed is None:
                    raise
                failed[i] = _why(exc)
            checked[i] = entry["raw_yara"]
        with db.session() as session:
            db._synchronous(session)
            _lock(session)
            latest, rules, entries, top = edit(session)
            if any(unchecked(i, e, checked) for i, e in entries.items()):
                continue
            if latest is not None and rules == latest.rules:
                return entries, _number(latest)
            member_plans = dict(
                (latest.member_plans if latest else None) or {}
            )
            for i, entry in entries.items():
                member = str(entry["id"])
                if i in compiled and unchecked(i, entry, {}):
                    member_plans[member] = dict(
                        plan_hash=reuse.plan_hash(
                            session,
                            compiled[i].sha256,
                            compiled[i].imports,
                            compile_options.key(),
                            entry["owner"],
                        ),
                        engine_build_hash=yarax.engine_build_hash(),
                    )
                elif (
                    changes[i].get("delete")
                    or changes[i].get("raw_yara") is not None
                ):
                    member_plans.pop(member, None)
            job = _new_job(session, "livehunt-version", actor, JobStatus.done)
            assert job.internal_id is not None
            number = max(top, _number(latest) + 1)
            _add(
                session,
                LivehuntVersion(
                    version=number,
                    rules=rules,
                    member_plans=member_plans,
                    job_id=job.internal_id,
                    created=db._clock(session),
                ),
            )
            # Numbers are set here: keep the sequence past them too.
            session.execute(
                text(
                    "SELECT setval(pg_get_serial_sequence("
                    "'livehuntversion', 'version'), :n)"
                ),
                {"n": number},
            )
            job.rule_name = job.reference = f"livehunt:v{number}"
            for agent in session.exec(select(AgentGroup)).all():
                _ensure_group(session, agent, number).ruleset_version = number
            db._notify(session)
            session.commit()
            return entries, number


def _cursor(session: Session, lh: Livehunt) -> Tuple[int, int, int]:
    """The group's first id, the id up to which every file of the group
    has its outcome (the batches still open start after it), and the
    highest id queued."""
    dataset = session.get_one(JobDataset, lh.dataset_id)
    binding = session.get_one(JobAgent, dataset.job_agent_id)
    high_water = dataset.stream_next or 0
    first = session.execute(
        text(
            "SELECT min(candidate_ids[1]) FROM jobdelivery"
            " WHERE dataset_id = :dataset"
        ),
        {"dataset": dataset.id},
    ).scalar_one()
    return (
        binding.start_id or 0,
        high_water if first is None else first - 1,
        high_water,
    )


def public(rule: Dict[str, Any]) -> Dict[str, Any]:
    """A rule set as shown: of its webhook, the scheme and host only."""
    url = rule.get("webhook")
    return rule | {"webhook": url and webhooks.origin(url)}


def list_rules(db: Any, owner: Optional[str] = None) -> Dict[str, Any]:
    """The current rule sets (only `owner`'s, if given) with their latest
    webhook POSTs, the version and each group's progress."""
    with db.session() as session:
        latest = _latest(session)
        rules = [
            r
            for r in (latest.rules if latest else {}).values()
            if owner in (None, r["owner"])
        ]
        groups = session.exec(select(Livehunt).order_by(col(Livehunt.id)))
        posts = webhooks.deliveries(
            session, [f"livehunt:{r['id']}" for r in rules], 5
        )
        return {
            "rules": sorted(
                (
                    public(r) | {"webhooks": posts[f"livehunt:{r['id']}"]}
                    for r in rules
                ),
                key=lambda r: r["id"],
            ),
            "ruleset_version": latest.version if latest else None,
            "cursors": [
                dict(
                    zip(
                        ("start_id", "cursor", "high_water"),
                        _cursor(session, lh),
                        strict=True,
                    ),
                    agent_group=lh.agent_group,
                    ruleset_version=lh.ruleset_version,
                )
                for lh in groups.all()
            ],
        }


def get_matches(
    db: Any,
    owner: Optional[str] = None,
    version: Optional[int] = None,
    limit: int = 100,
    after: Optional[int] = None,
) -> Dict[str, Any]:
    """Livehunt matches in id order, after the id `after`. With `owner`,
    only the rules of the rule sets that `owner` has now."""
    with db.session() as session:
        # The next of each version, then of all.
        q: Any = by_id(select(Match), LivehuntVersion.job_id, after or 0)
        mine: Tuple[str, ...] = ("",)
        if owner is not None:
            latest = _latest(session)
            owned = [
                r["namespace"]
                for r in (latest.rules if latest else {}).values()
                if r["owner"] == owner
            ]
            mine = tuple(ns + ":" for ns in owned)
            q = q.where(
                text(
                    "EXISTS (SELECT 1 FROM unnest(match.matches) AS r"
                    " WHERE split_part(r, ':', 1) = ANY(:owned))"
                ).bindparams(owned=owned)
            )
        match = aliased(Match, q.limit(limit).lateral())
        q = select(match, LivehuntVersion.version)
        q = q.select_from(LivehuntVersion).join(match, literal(True))
        if version is not None:
            q = q.where(LivehuntVersion.version == version)
        rows = session.exec(q.order_by(match.id).limit(limit)).all()
        items = [
            {
                "id": m.id,
                "file": display_path(m.file),
                "meta": m.meta,
                "matches": [r for r in m.matches if r.startswith(mine)],
                "context": {
                    k: v for k, v in m.context.items() if k.startswith(mine)
                },
                "ruleset_version": v,
            }
            for m, v in rows
        ]
        last = items[-1]["id"] if len(items) == limit else None
        return {"matches": items, "next_cursor": last}


def ensure(
    session: Session, group: str
) -> Optional[Tuple[JobDataset, JobAgent]]:
    """The group's livehunt dataset and binding if the catalog has ids
    past its cursor. Starts the standing job of a group that came after
    the last rule edit."""
    version = session.execute(
        text("SELECT max(version) FROM livehuntversion")
    ).scalar_one()
    if version is None:
        return None  # Livehunt has never had a rule.
    new = (
        select(CatalogFile.id)
        .where(CatalogFile.agent_group == group)
        .where(col(CatalogFile.id) > JobDataset.stream_next)
        .where(col(CatalogFile.retired_ns).is_(None))
        # In order: for any one, Postgres would read all files that there are.
        .order_by(col(CatalogFile.id))
        .limit(1)
        .scalar_subquery()
    )
    found = session.exec(
        select(Livehunt, JobDataset, JobAgent, new)
        .join(JobDataset, col(JobDataset.id) == Livehunt.dataset_id)
        .join(JobAgent, col(JobAgent.id) == JobDataset.job_agent_id)
        .where(Livehunt.agent_group == group)
    ).one_or_none()
    if found is not None:
        _, dataset, binding, first = found
        return (dataset, binding) if first is not None else None
    agent = session.exec(
        select(AgentGroup).where(AgentGroup.name == group)
    ).one_or_none()
    if agent is not None:
        _lock(session)
        # Read again: a rule edit may have held the lock.
        if (latest := _latest(session)) is not None:
            assert latest.version is not None
            _ensure_group(session, agent, latest.version)


def version_of(session: Session, job: Job) -> int:
    """The ruleset version the group's steps are scanned for now."""
    return session.exec(
        select(Livehunt.ruleset_version).where(
            Livehunt.job_id == job.internal_id
        )
    ).one()


ADD_OUTCOMES_SQL = text(
    """
    INSERT INTO livehuntoutcome
        (catalog_file_id, ruleset_version, outcome, reason, created)
    SELECT r.cid, :version, r.outcome, r.reason, :now
    FROM json_to_recordset(CAST(:rows AS json))
        AS r(cid bigint, outcome text, reason text)
    ON CONFLICT (catalog_file_id, ruleset_version) DO NOTHING
    """
)


def settle(
    session: Session,
    step: JobDelivery,
    version: int,
    outcomes: Sequence[Tuple[int, str, Optional[str]]],
    now: int,
    job: int = 0,
    newest: Mapping[str, Tuple[int, Optional[NewMatch], bool]] = {},
) -> None:
    """Record the final outcome of each file of a step under `version`,
    the one it was leased with, update the matches kept under `job` from
    each path's `newest` row (see scan_batch), and close the step: an
    open step is what holds the group's cursor back. A path whose later
    row another step settled first keeps what that one left. Call under
    the job lock."""
    rows = [{"cid": c, "outcome": k, "reason": r} for c, k, r in outcomes]
    session.execute(
        ADD_OUTCOMES_SQL,
        {"version": version, "now": now, "rows": json.dumps(rows)},
    )
    late = set(
        session.execute(
            SETTLED_LATER_SQL,
            {
                "version": version,
                "ids": [cid for cid, _, _ in newest.values()],
            },
        ).scalars()
    )
    kept = {n: row for n, row in newest.items() if row[0] not in late}
    clean = [name for name, (_, _, gone) in kept.items() if gone]
    matches = [match for _, match, _ in kept.values() if match is not None]
    if clean:
        session.execute(
            DELETE_MATCHES_SQL,
            {
                "job": job,
                "files": [
                    base64.b64encode(encode_path(name)).decode("ascii")
                    for name in clean
                ],
            },
        )
    if matches:
        rows = session.execute(
            UPSERT_MATCHES_SQL,
            {"job": job, "matches": match_rows(matches)},
        ).all()
        _notify(session, version, rows)
    session.delete(step)


def _notify(session: Session, version: int, rows: Sequence[Any]) -> None:
    """The webhook POSTs of the new or changed matches `rows`: each rule
    set's to its own."""
    for rule in session.get_one(LivehuntVersion, version).rules.values():
        ns = rule["namespace"] + ":"
        mine = [
            (i, decode_path(bytes(file)), found)
            for i, file, rules in rows
            if (found := [r for r in rules if r.startswith(ns)])
        ]
        webhooks.enqueue(
            session,
            rule.get("webhook"),
            f"livehunt:{rule['id']}",
            f"livehunt rule set {rule['name']}",
            mine,
        )


def _merge(
    outcomes: Dict[int, yarax.Outcome], names: Dict[int, str]
) -> yarax.Outcome:
    """A file's one outcome from those of each rule set: the matches of
    all that matched, under the first failure if any rule set has no
    verdict (named in the reason), else a match or no match. A match
    does not hide that another rule set still needs a look."""
    rules: List[str] = []
    context: Dict[str, Any] = {}
    failed = []
    for rid, out in sorted(outcomes.items()):
        ns = names[rid]
        if out.kind == yarax.MATCH:
            rules += [f"{ns}:{rule}" for rule in out.rules]
            for rule, value in (out.context or {}).items():
                context[f"{ns}:{rule}"] = value
        elif not out.is_verdict:
            failed.append((ns, out))
    size = max((o.size for o in outcomes.values()), default=-1)
    if rules:
        reason = " ".join(f"{ns}:{o.kind}" for ns, o in failed)
        kind = failed[0][1].kind if failed else yarax.MATCH
        kind_of_file = next(
            (o.file_type for o in outcomes.values() if o.file_type), ""
        )
        return yarax.Outcome(
            kind, reason, tuple(rules), context, size, file_type=kind_of_file
        )
    if failed:
        return failed[0][1]
    return yarax.Outcome(yarax.NO_MATCH, size=size)


UPSERT_MATCHES_SQL = text(
    """
    INSERT INTO match (job_id, file, meta, matches, context)
    SELECT :job, decode(m.file_b64, 'base64'), m.meta, m.matches, m.context
    FROM json_to_recordset(CAST(:matches AS json))
        AS m(file_b64 text, meta json, matches text[], context json)
    ON CONFLICT (job_id, md5(file)) WHERE catalog_file_id IS NULL DO UPDATE
    SET id = nextval(pg_get_serial_sequence('match', 'id')),
        meta = EXCLUDED.meta,
        matches = EXCLUDED.matches,
        context = EXCLUDED.context
    WHERE (match.meta::jsonb, match.matches, match.context::jsonb)
        IS DISTINCT FROM
        (EXCLUDED.meta::jsonb, EXCLUDED.matches, EXCLUDED.context::jsonb)
    RETURNING id, file, matches
    """
)

# Of the catalog rows `ids`, those whose raw path has a later row with an
# outcome under the version.
SETTLED_LATER_SQL = text(
    """
    SELECT c.id FROM catalogfile c
    WHERE c.id = ANY(:ids) AND EXISTS (
        SELECT FROM catalogfile n
        JOIN livehuntoutcome o ON o.catalog_file_id = n.id
            AND o.ruleset_version = :version
        WHERE n.path = c.path AND n.source IS NULL
          AND n.agent_group = c.agent_group AND n.id > c.id
    )
    """
)

# A raw file scanned again that matches nothing now keeps no match row.
DELETE_MATCHES_SQL = text(
    """
    DELETE FROM match
    WHERE job_id = :job
      AND catalog_file_id IS NULL
      AND md5(file) IN (
        SELECT md5(decode(f, 'base64'))
        FROM unnest(CAST(:files AS text[])) AS f
      )
    """
)


def scan_batch(agent: Any, claim: Any, renew: Any) -> None:
    """Scan a livehunt step for every enabled rule set of its version,
    and record one outcome per file. A rule set that times out or
    fails on a file costs only its own result there. A step that fails
    as a whole is tried again, and its files get an error once it has
    lost its lease too often (Database._expire)."""
    version, files = claim.livehunt_version, claim.files or []
    ids = claim.ids or []
    with agent.db.session() as session:
        ver = session.get_one(LivehuntVersion, version)
        rules, ver_job = _enabled(ver.rules), ver.job_id
    names = {int(r["id"]): r["namespace"] for r in rules}
    members = [
        sweep.Member(int(r["id"]), r["namespace"], r["raw_yara"])
        for r in rules
    ]
    stored = agent.db.stored_sources(files, agent.group_id)
    outcomes: List[Tuple[int, str, Optional[str]]] = []
    # A path's newest row in this step decides its match row: its match,
    # a delete when it is clean now, or nothing when it has no verdict.
    newest: Dict[str, Tuple[int, Optional[NewMatch], bool]] = {}
    keep = agent.db.deadline_keeper(claim.token, claim.timeout, renew)
    try:
        _engine.load(("livehunt", *members), members)
        for cid, name in zip(ids, files, strict=True):
            if not members:
                outcomes.append((cid, yarax.NO_MATCH, "no_rules"))
                continue
            # Each file gets the time it can take, as in the sweep.
            keep(_engine.limit() + claim.timeout)
            found, _, _, path, digest = sweep.scan_file(
                agent, claim.job, _engine, name, stored.get(name)
            )
            if found is None:
                # A filtered file has no scan verdict.
                outcomes.append((cid, yarax.NO_MATCH, "filtered"))
                out = None
            else:
                out = _merge(found, names)
                outcomes.append((cid, out.kind, out.reason[:200] or None))
            if cid < newest.get(name, (cid,))[0]:
                continue
            if out is None:
                newest[name] = (cid, None, False)
                continue
            match = None
            if out.rules:
                assert digest is not None
                match = agent.make_match(
                    claim.job.id,
                    name,
                    path or name,
                    list(out.rules),
                    out.context or {},
                    digest,
                    file_type=out.file_type,
                )
            gone = out.kind == yarax.NO_MATCH and name not in stored
            newest[name] = (cid, match, gone)
    finally:
        agent.plugins.cleanup()

    db = agent.db
    if not db.acknowledge_batch(
        claim.job.id,
        claim.token,
        [],
        sum(reason == "filtered" for _, _, reason in outcomes),
        settle=lambda session, step, now: settle(
            session,
            step,
            step.livehunt_version or version,
            outcomes,
            now,
            ver_job,
            newest,
        ),
    ):
        logging.warning("Livehunt step %s: lease lost", claim.token)
