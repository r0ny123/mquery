"""Livehunt: a standing search over the stage-2 catalog.

All enabled rule sets compile into one ruleset version. New catalog ids
above a group's high water mark are queued as ordinary steps, and every
file gets one final outcome."""

import base64
import json
import logging
import re
import secrets
from typing import Any, Dict, List, Optional, Sequence, Tuple, TypeVar

from sqlalchemy import text
from sqlmodel import Session, col, select

from . import admission, lanes, reuse, sweep
from .config import app_config
from .lib import yarax
from .lib.paths import display_path, encode_path
from .models.agentgroup import AgentGroup
from .models.generation import CatalogFile
from .models.job import Job, JobStatus
from .models.jobagent import JobAgent
from .models.jobdataset import JobDataset, JobDelivery
from .models.livehunt import Livehunt, LivehuntVersion
from .models.match import Match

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
        ),
    )
    assert binding.id is not None
    dataset = _add(
        session,
        JobDataset(job_agent_id=binding.id, dataset_id="livehunt", covered=0),
    )
    assert dataset.id is not None
    return _add(
        session,
        Livehunt(
            agent_group=agent.name,
            ruleset_version=version,
            start_id=start,
            high_water=start - 1,
            job_id=job.internal_id,
            dataset_id=dataset.id,
        ),
    )


def _edit(
    rules: Dict[str, Dict[str, Any]],
    base: int,
    now: int,
    rule_id: Optional[int],
    name: Optional[str],
    raw_yara: Optional[str],
    enabled: Optional[bool],
    actor: str,
    delete: bool,
) -> Dict[str, Any]:
    """Apply one change to `rules`, in place. Gives the rule set."""
    clean = (name or "").strip()
    taken = {r["name"] for r in rules.values()}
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
        new = dict(name=clean or None, raw_yara=raw_yara, enabled=enabled)
        new = {k: v for k, v in new.items() if v is not None}
        if any(entry[k] != v for k, v in new.items()):
            entry.update(new, updated=now)
        return entry
    if not clean:
        raise ValueError("Rule set name must not be empty")
    if not raw_yara:
        raise yarax.RuleRejected("Empty YARA rule source", [])
    if clean in taken:
        raise DuplicateRuleError(f"Rule set {clean!r} already exists")
    # The id is the version the rule set first appears in. So it is never
    # reused, and neither is its namespace, which says whose a match is.
    nid = base + 1
    entry = {
        "id": nid,
        "name": clean,
        "namespace": f"r{nid}_" + re.sub(r"[^A-Za-z0-9_]", "_", clean),
        "owner": actor,
        "raw_yara": raw_yara,
        "enabled": True if enabled is None else enabled,
        "created": now,
        "updated": now,
    }
    rules[str(nid)] = entry
    return entry


def save_rule(
    db: Any,
    rule_id: Optional[int] = None,
    *,
    name: Optional[str] = None,
    raw_yara: Optional[str] = None,
    enabled: Optional[bool] = None,
    actor: str = "anonymous",
    delete: bool = False,
) -> Tuple[Dict[str, Any], int]:
    """Create, change or delete a rule set and publish the ruleset
    version that results, unless nothing changed. Gives the rule set
    and the version."""
    if raw_yara is not None and not raw_yara.strip():
        raise yarax.RuleRejected("Empty YARA rule source", [])
    change = (rule_id, name, raw_yara, enabled, actor, delete)

    def edit(session: Session):
        latest = _latest(session)
        rules = {
            k: dict(v) for k, v in (latest.rules if latest else {}).items()
        }
        entry = _edit(rules, _number(latest), db._clock(session), *change)
        return latest, rules, entry

    def unchecked(entry: Dict[str, Any], checked: Optional[str]) -> bool:
        return (
            not delete
            and entry["enabled"]
            and bool(raw_yara or enabled)
            and entry["raw_yara"] != checked
        )

    # Check the change and compile its rule set first; apply it under
    # the lock to the newest version, again if the source moved meanwhile.
    checked: Optional[str] = None
    compiled: Optional[yarax.Compiled] = None
    compile_options = None
    while True:
        with db.session() as session:
            _, _, entry = edit(session)
        if unchecked(entry, checked):
            # In its own namespace it compiles alone just as it does
            # with others.
            compile_options = admission.options()
            compiled = admission.compile_bounded(
                entry["raw_yara"], opts=compile_options
            )
            checked = entry["raw_yara"]
        with db.session() as session:
            db._synchronous(session)
            _lock(session)
            latest, rules, entry = edit(session)
            if unchecked(entry, checked):
                continue
            if latest is not None and rules == latest.rules:
                return entry, _number(latest)
            member_plans = dict(
                (latest.member_plans if latest else None) or {}
            )
            member = str(entry["id"])
            if (
                compiled is not None
                and compile_options is not None
                and unchecked(entry, None)
            ):
                member_plans[member] = dict(
                    plan_hash=reuse.plan_hash(
                        session,
                        compiled.sha256,
                        compiled.imports,
                        compile_options.key(),
                        None,
                        entry["owner"],
                    ),
                    engine_build_hash=yarax.engine_build_hash(),
                )
            elif delete or raw_yara is not None:
                member_plans.pop(member, None)
            job = _new_job(session, "livehunt-version", actor, JobStatus.done)
            assert job.internal_id is not None
            version = _add(
                session,
                LivehuntVersion(
                    rules=rules,
                    member_plans=member_plans,
                    job_id=job.internal_id,
                    created=db._clock(session),
                ),
            )
            number = _number(version)
            job.rule_name = job.reference = f"livehunt:v{number}"
            for agent in session.exec(select(AgentGroup)).all():
                _ensure_group(session, agent, number).ruleset_version = number
            db._notify(session)
            session.commit()
            return entry, number


def _cursor(session: Session, lh: Livehunt) -> int:
    """The id up to which every file of the group has its outcome: the
    steps still open (one per batch, in id order) start after it."""
    first = session.execute(
        text(
            "SELECT min(CAST(livehunt_meta->>0 AS bigint))"
            " FROM jobdelivery WHERE job_id = :job"
        ),
        {"job": lh.job_id},
    ).scalar_one()
    return lh.high_water if first is None else int(first) - 1


def list_rules(db: Any, owner: Optional[str] = None) -> Dict[str, Any]:
    """The current rule sets (only `owner`'s, if given), the version and
    each group's progress."""
    with db.session() as session:
        latest = _latest(session)
        rules = (latest.rules if latest else {}).values()
        groups = session.exec(select(Livehunt).order_by(col(Livehunt.id)))
        return {
            "rules": sorted(
                (r for r in rules if owner in (None, r["owner"])),
                key=lambda r: r["id"],
            ),
            "ruleset_version": latest.version if latest else None,
            "cursors": [
                {
                    "agent_group": lh.agent_group,
                    "ruleset_version": lh.ruleset_version,
                    "start_id": lh.start_id,
                    "cursor": _cursor(session, lh),
                    "high_water": lh.high_water,
                }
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
        q = select(Match, LivehuntVersion.version).join(
            LivehuntVersion, col(LivehuntVersion.job_id) == Match.job_id
        )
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
        if version is not None:
            q = q.where(LivehuntVersion.version == version)
        if after is not None:
            q = q.where(col(Match.id) > after)
        rows = session.exec(q.order_by(col(Match.id)).limit(limit)).all()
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


def fill(session: Session, group: str, now: int) -> None:
    """Queue the group's next catalog ids above its high water mark as a
    step, if there are any. Locks the job row first, as an ack does."""
    from .db import BATCH_SIZE

    newest = text("SELECT max(version) FROM livehuntversion")
    agent = session.exec(
        select(AgentGroup).where(AgentGroup.name == group)
    ).one_or_none()
    lh = session.exec(
        select(Livehunt).where(Livehunt.agent_group == group)
    ).one_or_none()
    if agent is None:
        return
    if lh is None:  # a group that came after the last rule edit
        if session.execute(newest).scalar_one() is None:
            return
        _lock(session)
        lh = _ensure_group(
            session, agent, session.execute(newest).scalar_one()
        )
    new = (
        select(CatalogFile.id, CatalogFile.path)
        .where(CatalogFile.agent_group == group)
        .where(col(CatalogFile.retired_ns).is_(None))
        .order_by(col(CatalogFile.id))
    )
    if (
        session.exec(new.where(col(CatalogFile.id) > lh.high_water)).first()
        is None
    ):
        return
    job = session.exec(
        select(Job).where(Job.internal_id == lh.job_id).with_for_update()
    ).one()
    session.refresh(lh)  # the job lock orders the group's fills
    if job.status != JobStatus.processing:
        return
    rows = session.exec(
        new.where(col(CatalogFile.id) > lh.high_water).limit(BATCH_SIZE)
    ).all()
    if not rows:
        return
    lh.high_water = int(rows[-1][0])
    assert agent.id is not None
    session.add(
        JobDelivery(
            dataset_id=lh.dataset_id,
            job_id=lh.job_id,
            agent_id=agent.id,
            part=int(rows[0][0]),
            # Only the live edge is interactive: a backlog must not
            # starve the batch lane.
            lane=lanes.PRIORITY[
                lanes.BATCH if len(rows) == BATCH_SIZE else lanes.INTERACTIVE
            ],
            count=len(rows),
            timeout=app_config.queue.job_timeout,
            queued_at=now,
            files=[path for _, path in rows],
            livehunt_meta=[int(cid) for cid, _ in rows],
        )
    )
    session.flush()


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


def record(
    session: Session,
    step: JobDelivery,
    version: int,
    outcomes: Sequence[Tuple[int, str, Optional[str]]],
    now: int,
) -> None:
    """Record the final outcomes of a step's files, and close the step:
    an open step is what holds the group's cursor back."""
    rows = [{"cid": c, "outcome": k, "reason": r} for c, k, r in outcomes]
    session.execute(
        ADD_OUTCOMES_SQL,
        {"version": version, "now": now, "rows": json.dumps(rows)},
    )
    session.delete(step)


def give_up(
    session: Session, step: JobDelivery, version: int, now: int
) -> None:
    """The step lost its worker too often: each of its files gets an
    error under `version`, the one it was leased with. Call under the job
    lock."""
    outcomes = [
        (int(c), yarax.ERROR, "lease_lost") for c in step.livehunt_meta or []
    ]
    record(session, step, version, outcomes, now)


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
        return yarax.Outcome(kind, reason, tuple(rules), context, size)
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
    from .db import match_rows

    version, files = claim.livehunt_version, claim.files or []
    ids = claim.livehunt_ids or []
    with agent.db.session() as session:
        ver = session.get(LivehuntVersion, version)
        assert ver is not None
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
    newest: Dict[str, Tuple[int, Optional[Match], bool]] = {}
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
                )
            gone = out.kind == yarax.NO_MATCH and name not in stored
            newest[name] = (cid, match, gone)
    finally:
        agent.plugins.cleanup()

    clean = [name for name, (_, _, gone) in newest.items() if gone]
    matches = [m for _, m, _ in newest.values() if m is not None]
    db = agent.db
    with db.session() as session:
        claimed = db._claimed(session, claim.job.id, claim.token, on_time=True)
        if claimed is None:
            logging.warning("Livehunt step %s: lease lost", claim.token)
            return
        step = claimed[1]
        record(
            session,
            step,
            step.livehunt_version or version,
            outcomes,
            db._clock(session),
        )
        if clean:
            session.execute(
                DELETE_MATCHES_SQL,
                {
                    "job": ver_job,
                    "files": [
                        base64.b64encode(encode_path(name)).decode("ascii")
                        for name in clean
                    ],
                },
            )
        if matches:
            session.execute(
                UPSERT_MATCHES_SQL,
                {"job": ver_job, "matches": match_rows(matches)},
            )
        session.commit()
