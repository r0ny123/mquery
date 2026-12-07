"""Livehunt tests. The database ones need Postgres, as in conftest, and
fail without it."""

import importlib
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine, text
from sqlmodel import SQLModel, select

_src = Path(__file__).resolve().parents[1]
if str(_src.parent) not in sys.path:
    sys.path.insert(0, str(_src.parent))
_pkg = _src.name

app = importlib.import_module(f"{_pkg}.app")
config = importlib.import_module(f"{_pkg}.config")
conftest = importlib.import_module(f"{_pkg}.tests.conftest")
dbmodule = importlib.import_module(f"{_pkg}.db")
jobqueue = importlib.import_module(f"{_pkg}.jobqueue")
lanes = importlib.import_module(f"{_pkg}.lanes")
livehunt = importlib.import_module(f"{_pkg}.livehunt")
metadata = importlib.import_module(f"{_pkg}.metadata")
samples = importlib.import_module(f"{_pkg}.lib.samples")
schema = importlib.import_module(f"{_pkg}.schema")
sweep = importlib.import_module(f"{_pkg}.sweep")
tasks = importlib.import_module(f"{_pkg}.tasks")
yarax = importlib.import_module(f"{_pkg}.lib.yarax")
jobmodels = importlib.import_module(f"{_pkg}.models.job")
Job, JobStatus = jobmodels.Job, jobmodels.JobStatus

HIT = 'rule g { strings: $a = "HIT" condition: $a }'
V = 'rule v{0} {{ strings: $a = "V{0}" condition: $a }}'
ANON = app.User(None)


FINAL = (yarax.MATCH, yarax.NO_MATCH, yarax.TIMEOUT, yarax.ERROR)
SOUND = dict.fromkeys(
    ("missing_below_cursor", "duplicates", "not_final", "wrong"), 0
)


def check_livehunt_invariant(db, group: str = "default", expect=None) -> dict:
    """Every file of the group up to its cursor has exactly one final
    outcome, under a published version, with a match stored under that
    same version exactly when the outcome is a match. With
    `expect(path, version)`, the outcome must be the one it gives."""
    lh = next(
        c
        for c in livehunt.list_rules(db)["cursors"]
        if c["agent_group"] == group
    )
    with db.session() as session:
        latest = session.execute(
            text("SELECT max(version) FROM livehuntversion")
        ).scalar_one()
        rows = session.execute(
            text(
                "SELECT c.id, c.path, o.ruleset_version, o.outcome,"
                " (SELECT array_agg(v.version) FROM match m"
                "  JOIN livehuntversion v ON v.job_id = m.job_id"
                "  WHERE m.file = c.path)"
                " FROM catalogfile c LEFT JOIN livehuntoutcome o"
                " ON o.catalog_file_id = c.id"
                " WHERE c.agent_group = :group AND c.id >= :start"
                " AND NOT (:pilot = ANY(c.taints)) ORDER BY c.id"
            ),
            dict(
                group=group, start=lh["start_id"], pilot=livehunt.PILOT_TAINT
            ),
        ).all()
    seen: dict = {}
    for cid, path, version, kind, matched in rows:
        if version is not None:
            got = (bytes(path), version, kind, matched)
            seen.setdefault(cid, []).append(got)

    def final(version, kind) -> bool:
        return kind in FINAL and 1 <= version <= latest

    def wrong(path, version, kind, matched) -> bool:
        stored = [version] if kind == yarax.MATCH else None
        if matched != stored:
            return True
        return expect is not None and expect(path, version) != kind

    ids = {row[0] for row in rows}
    found = [o for got in seen.values() for o in got]
    return {
        **lh,
        "missing_below_cursor": sum(
            cid <= lh["cursor"]
            and not any(final(o[1], o[2]) for o in seen.get(cid, []))
            for cid in ids
        ),
        "duplicates": sum(len(got) > 1 for got in seen.values()),
        "not_final": sum(not final(o[1], o[2]) for o in found),
        "wrong": sum(wrong(*o) for o in found),
        "total_files": len(ids),
        "total_outcomes": len(found),
    }


def assert_sound(inv: dict) -> None:
    assert {k: inv[k] for k in SOUND} == SOUND, inv


def has(needle: bytes):
    """An `expect` for rules that match `needle`, its %d the version."""

    def expect(path, version):
        with open(path, "rb") as fh:
            hit = needle.replace(b"%d", b"%d" % version) in fh.read()
        return yarax.MATCH if hit else yarax.NO_MATCH

    return expect


def outcomes(db) -> list:
    with db.session() as session:
        return session.execute(
            text(
                "SELECT catalog_file_id, ruleset_version, outcome, reason"
                " FROM livehuntoutcome ORDER BY 1, 2"
            )
        ).all()


def test_merge_keeps_other_rule_sets_when_one_times_out():
    names = {1: "r1_a", 2: "r2_b", 3: "r3_c", 4: "r4_d"}
    hit = yarax.Outcome(yarax.MATCH, rules=("x",), context={"x": {}}, size=3)
    hit2 = yarax.Outcome(
        yarax.MATCH, rules=("y",), context={"y": {"$a": "1"}}, size=3
    )
    slow = yarax.Outcome(yarax.TIMEOUT, "engine", size=3)
    miss = yarax.Outcome(yarax.NO_MATCH, size=3)
    out = livehunt._merge({1: hit, 2: slow, 3: miss, 4: hit2}, names)
    assert (out.kind, out.rules, out.reason, out.context) == (
        yarax.MATCH,
        ("r1_a:x", "r4_d:y"),
        "r2_b:timeout",
        {"r1_a:x": {}, "r4_d:y": {"$a": "1"}},
    )
    assert livehunt._merge({2: slow, 3: miss}, names).kind == yarax.TIMEOUT
    assert livehunt._merge({3: miss}, names).kind == yarax.NO_MATCH


def test_lease_loss_uses_the_leased_ruleset_version(lh_env, monkeypatch):
    db = lh_env.db
    monkeypatch.setattr(dbmodule, "MAX_STEP_LEASES", 1)
    rule = create()
    lh_env.add_files([("a.bin", b"HIT"), ("b.bin", b"HIT")])
    assert db.lease("default").livehunt_version == 1
    assert update(rule["rule"]["id"], name="renamed")["ruleset_version"] == 2

    lh_env.clock_ahead += config.app_config.queue.lease + 5
    db.watch_searches(db.now())

    assert outcomes(db) == [
        (1, 1, "error", "lease_lost"),
        (2, 1, "error", "lease_lost"),
    ]


def test_unknown_lease_version_falls_back_to_current(lh_env):
    db = lh_env.db
    rule = create()
    lh_env.add_files([("a.bin", b"HIT")])
    claim = db.lease("default")
    assert claim.livehunt_version == 1
    assert update(rule["rule"]["id"], name="renamed")["ruleset_version"] == 2
    with db.session() as session:
        step = session.exec(
            select(livehunt.JobDelivery).where(
                livehunt.JobDelivery.token == claim.token
            )
        ).one()
        step.livehunt_version = None
        step.attempts = dbmodule.MAX_STEP_LEASES
        session.commit()

    db.fail_attempt(claim.job.id, claim.token, "worker lost")

    assert outcomes(db) == [(1, 2, "error", "lease_lost")]


def test_expired_lease_clears_its_version(lh_env):
    db = lh_env.db
    create()
    lh_env.add_files([("a.bin", b"HIT")])
    claim = db.lease("default")
    assert claim.livehunt_version == 1

    db.fail_attempt(claim.job.id, claim.token, "worker lost")

    with db.session() as session:
        step = session.exec(select(livehunt.JobDelivery)).one()
        assert (step.state, step.livehunt_version) == ("queued", None)
        assert step.lease_until is None and step.deadline is None


def test_filtered_file_records_no_match_reason(lh_env):
    db = lh_env.db
    create()
    lh_env.add_files([("a.bin", b"HIT")])
    claim = db.lease("default")
    cleaned = []
    agent = tasks.Agent("default", db)
    agent.plugins.active_plugins = [
        SimpleNamespace(
            is_filter=True,
            filter=lambda original, path: None,
            cleanup=lambda: cleaned.append(True),
        )
    ]

    livehunt.scan_batch(agent, claim, lambda *args: None)

    assert outcomes(db) == [(1, 1, "no_match", "filtered")]
    assert app.livehunt_matches(None, 10, None, ANON)["matches"] == []
    assert cleaned == [True]


@pytest.fixture
def lh_env(database_url, monkeypatch, tmp_path):
    db = dbmodule.Database()
    db.engine = create_engine(database_url, pool_size=20)
    conftest.reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    config.app_config.mquery.clear_cache()
    monkeypatch.setenv("MQUERY_INDEX_BACKEND", "s2")
    monkeypatch.setenv("MQUERY_BACKEND", "s2://local")
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)

    def plugins(manager, *args):
        manager.active_plugins = []
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)
    db.register_active_agent("default", "s2://local", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    state = SimpleNamespace(db=db, corpus=corpus, clock_ahead=0)
    real_clock = dbmodule.Database._clock
    monkeypatch.setattr(
        dbmodule.Database,
        "_clock",
        lambda self, session: real_clock(self, session) + state.clock_ahead,
    )

    def add_files(specs, group="default"):
        entries = []
        for name, content in specs:
            p = corpus / name
            p.write_bytes(content)
            entries.append((str(p), []))
        return db.register_catalog_files(group, entries)

    def drain(group="default"):
        n = 0
        while tasks.work_once(db, group):
            n += 1
        return n

    state.add_files, state.drain = add_files, drain
    try:
        yield state
    finally:
        monkeypatch.undo()
        for grp in (
            config.app_config.database,
            config.app_config.queue,
            config.app_config.mquery,
        ):
            grp.clear_cache()
        db.engine.dispose()


def create(name="r", raw=HIT, user=ANON, **kw):
    data = schema.LivehuntRuleSchema(name=name, raw_yara=raw, **kw)
    return app.livehunt_create_rule(data, user)


def update(rule_id, user=ANON, **kw):
    data = schema.LivehuntRuleSchema(**kw)
    return app.livehunt_update_rule(rule_id, data, user)


def test_livehunt_api_crud(lh_env):
    db = lh_env.db
    assert lh_env.add_files([("old.bin", b"LIVE_A")]) == [1]

    with pytest.raises(HTTPException) as bad:
        create("bad", "rule broken { condition: ")
    assert bad.value.status_code == 400

    # Livehunt starts after the newest catalog file.
    res1 = create(
        "owner_a", 'rule hit_a { strings: $a = "LIVE_A" condition: $a }'
    )
    assert res1["ruleset_version"] == 1
    assert app.livehunt_list_rules(ANON)["cursors"][0]["start_id"] == 2

    with pytest.raises(HTTPException) as dup:
        create("owner_a", "rule x { condition: true }")
    assert dup.value.status_code == 409

    res2 = create("owner_b", 'rule b { strings: $a = "BBBB" condition: $a }')
    assert res2["ruleset_version"] == 2

    new = lh_env.add_files([("new1.bin", b"LIVE_A"), ("new2.bin", b"clean")])
    lh_env.drain()
    inv = check_livehunt_invariant(db)
    assert_sound(inv)
    assert inv["cursor"] == new[-1]
    assert outcomes(db) == [(2, 2, "match", None), (3, 2, "no_match", None)]

    found = app.livehunt_matches(None, 50, None, ANON)["matches"]
    assert [(m["matches"], m["ruleset_version"]) for m in found] == [
        (["r1_owner_a:hit_a"], 2)
    ]
    rule_id = res1["rule"]["id"]
    assert update(rule_id, enabled=True)["ruleset_version"] == 2  # no-op
    renamed = update(rule_id, name="a2")
    assert (renamed["rule"]["name"], renamed["ruleset_version"]) == ("a2", 3)
    with pytest.raises(HTTPException) as taken:
        update(rule_id, name="owner_b")
    assert taken.value.status_code == 409
    assert update(rule_id, enabled=False)["ruleset_version"] == 4
    lh_env.add_files([("off.bin", b"LIVE_A BBBB")])
    lh_env.drain()
    assert outcomes(db)[-1] == (4, 4, "match", None)
    found = app.livehunt_matches(4, 50, None, ANON)["matches"]
    assert [m["matches"] for m in found] == [["r2_owner_b:b"]]
    assert app.livehunt_delete_rule(rule_id, ANON).status == "ok"
    with pytest.raises(HTTPException) as gone:
        app.livehunt_delete_rule(rule_id, ANON)
    assert gone.value.status_code == 404


def test_livehunt_owners_see_their_own(lh_env, monkeypatch):
    roles = {
        "alice": [],
        "bob": [],
        "admin": [app.UserRole.can_list_all_queries],
    }
    monkeypatch.setattr(
        app,
        "get_user_roles",
        lambda user: roles[user.name] + [app.UserRole.can_manage_queries],
    )
    users = {name: SimpleNamespace(name=name) for name in roles}
    a = create(
        "a", 'rule ra { strings: $a = "AAA" condition: $a }', users["alice"]
    )
    create("b", 'rule rb { strings: $a = "BBB" condition: $a }', users["bob"])
    lh_env.add_files([("ab.bin", b"AAA BBB")])
    lh_env.drain()

    def seen(user):
        rules = app.livehunt_list_rules(users[user])["rules"]
        found = app.livehunt_matches(None, 10, None, users[user])["matches"]
        return [r["name"] for r in rules], [
            (m["matches"], sorted(m["context"])) for m in found
        ]

    assert seen("alice") == (["a"], [(["r1_a:ra"], ["r1_a:ra"])])
    assert seen("bob") == (["b"], [(["r2_b:rb"], ["r2_b:rb"])])
    both = ["r1_a:ra", "r2_b:rb"]
    assert seen("admin") == (["a", "b"], [(both, both)])
    with pytest.raises(HTTPException) as other:
        app.livehunt_delete_rule(a["rule"]["id"], users["bob"])
    assert other.value.status_code == 404


def test_livehunt_cursor_waits_for_gaps_and_handles_sequence_gaps(
    lh_env, monkeypatch
):
    db = lh_env.db
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    create()
    files = [(f"f{i}.bin", b"HIT" if i % 2 else b"miss") for i in range(1, 5)]
    assert lh_env.add_files(files) == [1, 2, 3, 4]

    real_record = livehunt.record

    def record(*args):  # look from another transaction before the commit
        real_record(*args)
        assert_sound(check_livehunt_invariant(db))

    monkeypatch.setattr(livehunt, "record", record)
    c1, c2 = db.lease("default"), db.lease("default")
    assert (c1.livehunt_ids, c2.livehunt_ids) == ([1, 2], [3, 4])
    tasks.run_claim(db, "default", c2)
    assert check_livehunt_invariant(db)["cursor"] == 0
    tasks.run_claim(db, "default", c1)
    assert check_livehunt_invariant(db)["cursor"] == 4

    with db.session() as session:
        session.execute(text("SELECT setval('catalogfile_id_seq', 5, true)"))
        session.commit()
    assert lh_env.add_files([("f6.bin", b"HIT")]) == [6]
    lh_env.drain()
    inv = check_livehunt_invariant(db, expect=has(b"HIT"))
    assert_sound(inv)
    assert inv["cursor"] == 6
    assert [row[:3] for row in outcomes(db)] == [
        (1, 1, "match"),
        (2, 1, "no_match"),
        (3, 1, "match"),
        (4, 1, "no_match"),
        (6, 1, "match"),
    ]


def test_livehunt_reaches_a_group_added_after_the_rules(lh_env):
    db = lh_env.db
    create()
    db.register_active_agent("late", "s2://local", {}, [])
    lh_env.add_files([("before.bin", b"HIT")], group="late")
    assert lh_env.drain("late") == 0  # it starts after the newest file
    lh_env.add_files([("other.bin", b"HIT")])
    lh_env.add_files([("after.bin", b"HIT")], group="late")
    lh_env.drain("late")
    assert [row[:2] for row in outcomes(db)] == [(3, 1)]
    lh_env.drain()
    assert [row[:3] for row in outcomes(db)] == [
        (2, 1, "match"),
        (3, 1, "match"),
    ]


def test_livehunt_stale_lease_is_fenced(lh_env):
    db = lh_env.db
    create()
    missing = str(lh_env.corpus / "missing.bin")
    db.register_catalog_files("default", [(missing, [])])
    lh_env.add_files([("good.bin", b"HIT")])

    c1 = db.lease("default")
    lh_env.clock_ahead = config.app_config.queue.lease + 5
    db.watch_searches(db.now())
    c2 = db.lease("default")
    assert c2.token != c1.token
    tasks.run_claim(db, "default", c2)
    tasks.run_claim(db, "default", c1)  # too late: not recorded

    inv = check_livehunt_invariant(db)
    assert (inv["cursor"], inv["duplicates"], inv["total_outcomes"]) == (
        2,
        0,
        2,
    )
    assert [row[:3] for row in outcomes(db)] == [
        (1, 1, "error"),
        (2, 1, "match"),
    ]


def test_livehunt_late_result_is_fenced_before_the_reaper_runs(lh_env):
    db = lh_env.db
    create()
    lh_env.add_files([("good.bin", b"HIT")])

    c1 = db.lease("default")
    lh_env.clock_ahead = config.app_config.queue.lease + 5
    tasks.run_claim(db, "default", c1)  # its lease ran out: not recorded
    assert outcomes(db) == []
    assert app.livehunt_matches(None, 10, None, ANON)["matches"] == []

    c2 = db.lease("default")
    assert c2.token != c1.token
    tasks.run_claim(db, "default", c2)
    assert outcomes(db) == [(1, 1, "match", None)]
    assert_sound(check_livehunt_invariant(db, expect=has(b"HIT")))


def test_livehunt_scan_across_an_edit_keeps_the_leased_version(lh_env):
    """A step is scanned with the rules it was leased with and recorded
    under that version, whatever was published meanwhile."""
    db = lh_env.db
    rule_id = create(raw=V.format(1))["rule"]["id"]
    lh_env.add_files([("a.bin", b"V1 V2 V3 V4"), ("b.bin", b"clean")])
    first = db.lease("default")
    assert update(rule_id, raw_yara=V.format(2))["ruleset_version"] == 2
    tasks.run_claim(db, "default", first)

    # Leased under 2, lost, leased again under 3, then 4 is published.
    lh_env.add_files([("c.bin", b"V1 V2 V3 V4"), ("d.bin", b"clean")])
    assert db.lease("default").livehunt_version == 2
    lh_env.clock_ahead += config.app_config.queue.lease + 5
    db.watch_searches(db.now())
    assert update(rule_id, raw_yara=V.format(3))["ruleset_version"] == 3
    retry = db.lease("default")
    assert retry.livehunt_version == 3
    assert update(rule_id, raw_yara=V.format(4))["ruleset_version"] == 4
    tasks.run_claim(db, "default", retry)

    assert outcomes(db) == [
        (1, 1, "match", None),
        (2, 1, "no_match", None),
        (3, 3, "match", None),
        (4, 3, "no_match", None),
    ]
    found = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [
        (Path(m["file"]).name, m["matches"], m["ruleset_version"])
        for m in found
    ] == [("a.bin", ["r1_r:v1"], 1), ("c.bin", ["r1_r:v3"], 3)]
    assert_sound(check_livehunt_invariant(db, expect=has(b"V%d")))


@pytest.mark.parametrize("publish_before_retry", [False, True])
def test_lease_loss_records_the_last_leased_version(
    lh_env, monkeypatch, publish_before_retry
):
    db = lh_env.db
    monkeypatch.setattr(dbmodule, "MAX_STEP_LEASES", 2)
    rule = create()
    lh_env.add_files([("a.bin", b"HIT"), ("b.bin", b"HIT")])

    first = db.lease("default")
    assert first.livehunt_version == 1
    lh_env.clock_ahead += config.app_config.queue.lease + 5
    db.watch_searches(db.now())

    if publish_before_retry:
        assert (
            update(rule["rule"]["id"], name="renamed")["ruleset_version"] == 2
        )
    last = db.lease("default")
    expected = 2 if publish_before_retry else 1
    assert last.livehunt_version == expected
    if not publish_before_retry:
        assert (
            update(rule["rule"]["id"], name="renamed")["ruleset_version"] == 2
        )
    lh_env.clock_ahead += config.app_config.queue.lease + 5
    db.watch_searches(db.now())

    with db.session() as session:
        result = session.execute(
            text(
                "SELECT catalog_file_id, ruleset_version, outcome, reason"
                " FROM livehuntoutcome ORDER BY catalog_file_id"
            )
        ).all()
    assert result == [
        (1, expected, "error", "lease_lost"),
        (2, expected, "error", "lease_lost"),
    ]


def test_livehunt_survives_failing_steps(lh_env, monkeypatch):
    """A failing step is tried again and, once it has lost its lease too
    often, gives its files an error. Either way livehunt goes on."""
    db = lh_env.db
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    create()
    lh_env.add_files([("a.bin", b"HIT"), ("b.bin", b"HIT")])
    real = sweep.scan_file

    def broken(*args):
        raise RuntimeError("plugin trouble")

    monkeypatch.setattr(sweep, "scan_file", broken)
    assert lh_env.drain() == dbmodule.MAX_STEP_LEASES
    assert outcomes(db) == [
        (1, 1, "error", "lease_lost"),
        (2, 1, "error", "lease_lost"),
    ]

    calls = []

    def flaky(*args):  # the engine dies once, then works
        calls.append(1)
        if len(calls) == 1:
            raise sweep.EngineError("The sweep's engine died loading")
        return real(*args)

    monkeypatch.setattr(sweep, "scan_file", flaky)
    lh_env.add_files([("c.bin", b"HIT")])
    assert lh_env.drain() == 2
    assert outcomes(db)[-1] == (3, 1, "match", None)
    inv = check_livehunt_invariant(db)
    assert_sound(inv)
    assert inv["cursor"] == 3
    with db.session() as session:
        status = select(Job.status).where(Job.rule_name == "livehunt:default")
        assert session.exec(status).all() == [JobStatus.processing]


def test_livehunt_backlog_does_not_starve_the_batch_lane(lh_env, monkeypatch):
    db = lh_env.db
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 2)
    create()
    lh_env.add_files([(f"initial{i}.bin", b"x") for i in range(12)])
    with db.session() as session:
        other = livehunt._new_job(session, "other", "x", JobStatus.processing)
        other.livehunt = False
        binding = livehunt._add(
            session,
            livehunt.JobAgent(
                job_id=other.internal_id, agent_id=1, ursadb_url=""
            ),
        )
        dataset = livehunt._add(
            session,
            livehunt.JobDataset(job_agent_id=binding.id, dataset_id="d"),
        )
        other_id, job_id, dataset_id = other.id, other.internal_id, dataset.id
        session.commit()

    for i in range(4):
        lh_env.add_files([(f"new{i}-{j}.bin", b"x") for j in range(2)])
        with db.session() as session:
            session.add(
                livehunt.JobDelivery(
                    dataset_id=dataset_id,
                    job_id=job_id,
                    agent_id=1,
                    part=i,
                    lane=lanes.PRIORITY[lanes.BATCH],
                    count=0,
                    timeout=60,
                    queued_at=db._clock(session) - 1000,
                    files=[],
                )
            )
            session.commit()
        first = db.lease("default")
        assert first.livehunt_version is None and first.job.id == other_id
        live = db.lease("default")
        assert live.livehunt_ids == [2 * i + 1, 2 * i + 2]
        tasks.run_claim(db, "default", live)

    assert len(outcomes(db)) == 8
    lh_env.add_files([("edge.bin", b"x")])
    while db.lease("default") is not None:
        pass
    with db.session() as session:
        rows = session.execute(
            text(
                "SELECT lane, count FROM jobdelivery WHERE livehunt_meta IS NOT NULL"
            )
        ).all()
        expected = [(lanes.PRIORITY[lanes.INTERACTIVE], 1)]
        expected += [(lanes.PRIORITY[lanes.BATCH], 2)] * 6
        assert sorted(rows) == expected


def test_livehunt_follows_a_group_that_moved(lh_env, monkeypatch):
    db = lh_env.db
    create()
    lh_env.add_files([("a.bin", b"HIT")])
    db.register_active_agent("default", "s2://moved", {}, [])
    monkeypatch.setenv("MQUERY_BACKEND", "s2://moved")
    config.app_config.mquery.clear_cache()
    claim = db.lease("default")
    assert claim.endpoint == "s2://moved"
    tasks.run_claim(db, "default", claim)
    assert outcomes(db) == [(1, 1, "match", None)]

    # A step queued before the move, with no newer file, follows too.
    lh_env.add_files([("b.bin", b"HIT")])
    assert db.lease("default").endpoint == "s2://moved"
    db.register_active_agent("default", "s2://again", {}, [])
    monkeypatch.setenv("MQUERY_BACKEND", "s2://again")
    config.app_config.mquery.clear_cache()
    lh_env.clock_ahead += config.app_config.queue.lease + 5
    db.watch_searches(db.now())
    claim = db.lease("default")
    assert claim.endpoint == "s2://again"
    tasks.run_claim(db, "default", claim)
    assert outcomes(db) == [(1, 1, "match", None), (2, 1, "match", None)]


def test_livehunt_stored_sample_is_scanned_decompressed(lh_env):
    db = lh_env.db
    create(raw='rule z { strings: $a = "ABCDEFGHABCDEFGH" condition: $a }')
    blob = samples.encode(b"ABCDEFGH" * 4000)
    assert b"ABCDEFGHABCDEFGH" not in blob
    stored, plain = lh_env.corpus / "s.zst", lh_env.corpus / "p.zst"
    bare = lh_env.corpus / "s"
    for p in (stored, plain, bare):
        p.write_bytes(blob)
    db.register_catalog_files(
        "default",
        [(str(stored), []), (str(plain), []), (str(bare), [])],
        {str(stored): "/orig/a.exe", str(bare): "/orig/b.exe"},
    )
    lh_env.drain()
    assert [row[2] for row in outcomes(db)] == ["match", "no_match", "match"]


def test_livehunt_notify_wakes_waiter_and_edit_live_under_1s(
    lh_env, monkeypatch
):
    db = lh_env.db
    res = create(raw='rule v1 { strings: $a = "V1" condition: $a }')
    lh_env.add_files([("pre.bin", b"V1 V2_HIT")])
    lh_env.drain()
    assert outcomes(db) == [(1, 1, "match", None)]
    before = app.livehunt_matches(1, 10, None, ANON)["matches"]
    assert [
        (Path(m["file"]).name, m["matches"], m["ruleset_version"])
        for m in before
    ] == [("pre.bin", ["r1_r:v1"], 1)]

    stop = threading.Event()
    waiting = threading.Event()
    errors = []
    real_wait = jobqueue.Waiter.wait

    def wait(self, timeout):
        self._listen()
        waiting.set()
        real_wait(self, timeout)

    monkeypatch.setattr(jobqueue.Waiter, "wait", wait)
    monkeypatch.setattr(jobqueue, "POLL_SECONDS", 5.0)

    def worker_loop():
        try:
            jobqueue.serve(
                db.engine, lambda: tasks.work_once(db, "default"), stop.is_set
            )
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker_loop, daemon=True)
    thread.start()
    try:
        assert waiting.wait(5), "The worker did not start waiting"
        # The edit must be the only notification that wakes the worker.
        with monkeypatch.context() as quiet:
            quiet.setattr(db, "_notify", lambda session: None)
            lh_env.add_files([("post.bin", b"V2_HIT")])

        t0 = time.monotonic()
        raw = 'rule v2 { strings: $a = "V2_HIT" condition: $a }'
        version = update(res["rule"]["id"], raw_yara=raw)["ruleset_version"]
        assert version == 2
        found = []
        while not found and time.monotonic() < t0 + 1.0:
            found = app.livehunt_matches(version, 10, None, ANON)["matches"]
            if not found:
                time.sleep(0.005)
        elapsed = time.monotonic() - t0
        assert found, "The new version did not scan the file added after it"
        assert [
            (Path(m["file"]).name, m["matches"], m["ruleset_version"])
            for m in found
        ] == [("post.bin", ["r1_r:v2"], version)]
        assert elapsed <= 1.0, f"The edit took {elapsed:.3f}s to go live"
    finally:
        stop.set()
        with db.session() as session:
            db._notify(session)
            session.commit()
        thread.join(timeout=3.0)
    assert not thread.is_alive()
    assert not errors


def test_livehunt_chaos_drill(database_url):
    from .livehunt_chaos import run_chaos_drill

    inv = run_chaos_drill(database_url, num_files=200, kills=20)
    assert_sound(inv)
    assert inv["total_outcomes"] == inv["total_files"] == 200
    assert inv["versions_seen"] == [1, 2]
