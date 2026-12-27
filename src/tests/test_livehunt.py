"""Livehunt tests. The database ones need Postgres, as in conftest."""

import importlib
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine, event, text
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
library = importlib.import_module(f"{_pkg}.library")
livehunt = importlib.import_module(f"{_pkg}.livehunt")
metadata = importlib.import_module(f"{_pkg}.metadata")
samples = importlib.import_module(f"{_pkg}.lib.samples")
schema = importlib.import_module(f"{_pkg}.schema")
sweep = importlib.import_module(f"{_pkg}.sweep")
tasks = importlib.import_module(f"{_pkg}.tasks")
webhooks = importlib.import_module(f"{_pkg}.webhooks")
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
    same version when the outcome is a match, and none for no match. With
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
                " AND c.retired_ns IS NULL"
                " ORDER BY c.id"
            ),
            dict(group=group, start=lh["start_id"]),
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
        # A file without a verdict may hold the matches of other rule sets.
        partial = kind not in yarax.VERDICTS and matched == [version]
        if matched != stored and not partial:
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
    # The matches are kept, and the file still lacks a verdict for r2_b.
    assert (out.kind, out.rules, out.reason, out.context) == (
        yarax.TIMEOUT,
        ("r1_a:x", "r4_d:y"),
        "r2_b:timeout",
        {"r1_a:x": {}, "r4_d:y": {"$a": "1"}},
    )
    assert livehunt._merge({2: slow, 3: miss}, names).kind == yarax.TIMEOUT
    assert livehunt._merge({3: miss}, names).kind == yarax.NO_MATCH


def test_a_match_and_a_failure_on_one_file_stay_apart(lh_env, monkeypatch):
    """One rule set matches a file, another times out on it: the match
    is stored and the file's outcome says it has no verdict yet."""
    db = lh_env.db
    create("hit", HIT)
    create("slow", 'rule s { strings: $a = "MISS" condition: $a }')
    lh_env.add_files([("a.bin", b"HIT")])
    real = sweep.scan_file

    def scan_file(*args, **kwargs):
        found, *rest = real(*args, **kwargs)
        slow = max(found)  # the second rule set
        found[slow] = yarax.Outcome(yarax.TIMEOUT, "engine")
        return found, *rest

    monkeypatch.setattr(sweep, "scan_file", scan_file)
    lh_env.drain()

    [(_, _, kind, reason)] = outcomes(db)
    assert kind == yarax.TIMEOUT and "timeout" in reason
    matches = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["matches"] for m in matches] == [["r1_hit:g"]]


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
    monkeypatch.setattr(metadata, "FINE_SLACK_NS", 0)
    monkeypatch.setattr(tasks, "Database", lambda *args: db)

    def plugins(manager, *args):
        manager.active_plugins = []
        manager.plugin_classes = []

    monkeypatch.setattr(tasks.PluginManager, "__init__", plugins)
    db.register_active_agent("default", {}, [])
    db.set_config_key("Mquery", "query_allow_slow", "true")

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    state = SimpleNamespace(db=db, corpus=corpus, clock_ahead=0)
    conftest.move_clock(db.engine, lambda now: f"{now} + {state.clock_ahead}")

    def add_files(specs, group="default"):
        entries = []
        for name, content in specs:
            p = corpus / name
            p.write_bytes(content)
            entries.append(str(p))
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


def test_livehunt_records_each_admitted_member_build(lh_env):
    regular = create("regular")["rule"]
    volatile = create("volatile", 'import "time" rule t { condition: true }')[
        "rule"
    ]
    with lh_env.db.session() as session:
        first = session.get(livehunt.LivehuntVersion, 1)
        second = session.get(livehunt.LivehuntVersion, 2)
    regular_id, volatile_id = str(regular["id"]), str(volatile["id"])
    assert first.member_plans[regular_id]["plan_hash"]
    assert second.member_plans[regular_id] == first.member_plans[regular_id]
    assert second.member_plans[volatile_id] == {
        "plan_hash": None,
        "engine_build_hash": yarax.engine_build_hash(),
    }
    assert "plan_hash" not in regular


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


def _posts(db):
    with db.session() as session:
        rows = session.exec(select(webhooks.WebhookOutbox)).all()
        return [(r.source, r.url, json.loads(r.body)["matches"]) for r in rows]


def test_livehunt_posts_each_rule_sets_new_matches(lh_env, monkeypatch):
    """A step's new or changed matches are written for each rule set's
    webhook, or the default, with that step: once, and only its own."""
    with pytest.raises(HTTPException, match="http:// or https://"):
        create("a", webhook="ftp://hook.test")
    a = create("a", 'rule ra { strings: $a = "AAAA" condition: $a }')
    create("b", 'rule rb { strings: $a = "BBBB" condition: $a }')
    lh_env.add_files([("f.bin", b"AAAA BBBB")])
    lh_env.drain()
    assert _posts(lh_env.db) == []  # No webhook anywhere.

    public = [(2, 1, 6, "", ("93.184.216.34", 80))]
    monkeypatch.setattr(webhooks.socket, "getaddrinfo", lambda *a, **k: public)
    monkeypatch.setenv("WEBHOOK_URL", "https://default.test/")
    config.app_config.webhook.clear_cache()
    update(a["rule"]["id"], webhook="http://a.test/")
    lh_env.add_files([("g.bin", b"AAAA BBBB"), ("h.bin", b"AAAA")])
    lh_env.drain()
    lh_env.add_files([("g.bin", b"AAAA BBBB")])  # Unchanged: no POST.
    lh_env.drain()
    config.app_config.webhook.clear_cache()
    posts = _posts(lh_env.db)
    files = [[m["file"].rsplit("/")[-1] for m in p[2]] for p in posts]
    assert [p[:2] for p in posts] == [
        ("livehunt:1", "http://a.test/"),
        ("livehunt:2", "https://default.test/"),
    ]
    assert files == [["g.bin", "h.bin"], ["g.bin"]]
    assert [m["rules"] for m in posts[1][2]] == [["r2_b:rb"]]
    rules = app.livehunt_list_rules(ANON)["rules"]
    assert rules[0]["webhooks"][0]["sent"] is None
    assert rules[0]["webhook"] == "http://a.test:80"  # Never its path.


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

    real_settle = livehunt.settle

    def settle(*args):  # look from another transaction before the commit
        real_settle(*args)
        assert_sound(check_livehunt_invariant(db))

    monkeypatch.setattr(livehunt, "settle", settle)
    c1, c2 = db.lease("default"), db.lease("default")
    assert (c1.ids, c2.ids) == ([1, 2], [3, 4])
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


def test_livehunt_reads_few_of_many_rows(lh_env):
    """To see that the catalog has no new file, as idle workers do all the
    time, and to list its matches, which come after those of a search."""
    db = lh_env.db
    create()
    files = [(f"{n}.bin", b"no") for n in range(2000)]
    lh_env.add_files([*files, ("a.bin", b"HIT")])
    with db.session() as session:
        search = livehunt._new_job(session, "search", "x", JobStatus.done)
        session.execute(
            text(
                "INSERT INTO match (job_id, file, context, matches)"
                " SELECT :job, CAST('f' || n AS bytea), '{}',"
                " ARRAY[repeat('r', 1000)] FROM generate_series(1, 2000) AS n"
            ),
            {"job": search.internal_id},
        )
        session.commit()
    lh_env.drain()
    with db.engine.begin() as conn:
        conn.execute(text("ANALYZE"))
    with conftest.rows_read(db.engine) as read:
        assert db.lease("default") is None
        (match,) = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert match["file"].endswith("/a.bin")
    assert max(read.values()) < 100, read


def test_livehunt_reaches_a_group_added_after_the_rules(lh_env):
    db = lh_env.db
    create()
    db.register_active_agent("late", {}, [])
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


def test_livehunt_new_group_starts_at_a_version_made_meanwhile(
    lh_env, monkeypatch
):
    create()
    lh_env.db.register_active_agent("late", {}, [])
    lh_env.add_files([("before.bin", b"HIT")], group="late")
    lock = livehunt._lock

    def edited_before(session):
        monkeypatch.setattr(livehunt, "_lock", lock)
        create(name="second")
        with lh_env.db.session() as other:
            # The edit had listed the groups before this one came.
            other.execute(
                text("DELETE FROM livehunt WHERE agent_group = 'late'")
            )
            other.commit()
        lock(session)

    monkeypatch.setattr(livehunt, "_lock", edited_before)
    lh_env.drain("late")
    with lh_env.db.session() as session:
        versions = session.execute(
            text(
                "SELECT ruleset_version FROM livehunt WHERE agent_group = 'late'"
            )
        ).scalars()
        assert list(versions) == [2]


def test_livehunt_stale_lease_is_fenced(lh_env):
    db = lh_env.db
    create()
    missing = str(lh_env.corpus / "missing.bin")
    db.register_catalog_files("default", [missing])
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
            livehunt.JobAgent(job_id=other.internal_id, agent_id=1),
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
        assert live.ids == [2 * i + 1, 2 * i + 2]
        tasks.run_claim(db, "default", live)

    assert len(outcomes(db)) == 8
    lh_env.add_files([("edge.bin", b"x")])
    while db.lease("default") is not None:
        pass
    with db.session() as session:
        rows = session.execute(
            text(
                "SELECT lane, count FROM jobdelivery WHERE candidate_ids IS NOT NULL"
            )
        ).all()
        expected = [(lanes.PRIORITY[lanes.INTERACTIVE], 1)]
        expected += [(lanes.PRIORITY[lanes.BATCH], 2)] * 6
        assert sorted(rows) == expected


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
        [str(stored), str(plain), str(bare)],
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


# Rule sets with global and private rules, and the same rule names in
# several of them.
PATCH_BASE = {
    1: "global rule small { condition: filesize < 64 }\n"
    'rule a { strings: $x = "abc" condition: $x }',
    2: 'private rule p { strings: $x = "abc" condition: $x }\n'
    "rule a { condition: p and filesize < 100 }",
    3: 'rule a { strings: $x = "zzz" condition: $x }',
    4: 'rule b { strings: $x = "abc" condition: $x }',
}
PATCH_FILES = {
    "x.bin": b"abc",
    "y.bin": b"abc".ljust(500, b"\0"),
    "z.bin": b"zzz abc",
}


def _edit(sources):
    return {
        **sources,
        4: "global rule big { condition: filesize > 100 }\n"
        'rule b { strings: $x = "abc" condition: $x }',
    }


def _add(sources):
    return {
        **sources,
        5: 'rule a { strings: $x = "abc" condition: $x }',
        6: "rule c { condition: nope }",
    }


def _disable(sources):
    return {k: v for k, v in sources.items() if k != 3}


def _delete(sources):
    return {k: v for k, v in sources.items() if k != 1}


def _members(sources):
    return [sweep.Member(k, f"r{k}", v) for k, v in sorted(sources.items())]


def _scans(scanner, options):
    return {
        name: scanner.scan(data, yarax.externals_for(name, options))
        for name, data in PATCH_FILES.items()
    }


@pytest.mark.parametrize(
    "changes",
    [[_edit], [_add], [_disable], [_delete], [_edit, _add, _disable, _delete]],
)
def test_a_patched_build_scans_as_a_full_build(changes):
    options = yarax.Options()
    base = sweep.SharedScanner(_members(PATCH_BASE), options, 5)
    sources = dict(PATCH_BASE)
    for change in changes:
        sources = change(sources)
    patched = sweep.patch(base, 1 << 20, _members(sources), options, 5)
    assert isinstance(patched, sweep.Patched)
    full = sweep.SharedScanner(_members(sources), options, 5)
    assert _scans(patched, options) == _scans(full, options)
    if changes in ([_disable], [_delete]):
        assert patched.delta.together is None  # nothing to compile


def test_only_a_small_change_is_patched():
    options = yarax.Options()
    base = sweep.SharedScanner(_members(PATCH_BASE), options, 5)
    edited = _members(_edit(PATCH_BASE))
    assert sweep.patch(base, 10, edited, options, 5) is None
    assert sweep.patch(base, 1 << 20, edited, options, 1) is None
    assert sweep.patch(base, 10, _members(PATCH_BASE), options, 5) is base


def _engine_scans(engine):
    full = sweep.SharedScanner(*engine._load())
    options = livehunt.admission.options()
    assert _scans(engine, options) == _scans(full, options)


def test_an_edit_is_patched_in_and_the_full_build_swapped_in_later():
    engine = sweep.Engine(patch_limit=1 << 20)
    try:
        engine.load(("v1",), _members(PATCH_BASE))
        _engine_scans(engine)
        first = engine.process
        engine.load(("v2",), _members(_add(_edit(PATCH_BASE))))
        assert engine.patched and engine.process is first
        assert engine.next is not None
        _engine_scans(engine)
        assert engine.next[1].poll(60)  # the full build is ready
        engine.load(("v2",), engine.searches)
        assert not engine.patched and engine.next is None
        assert engine.process is not first and not first.is_alive()
        _engine_scans(engine)
    finally:
        engine.stop()


def test_a_patched_engine_scans_local_files_by_path(tmp_path):
    for name, data in PATCH_FILES.items():
        (tmp_path / name).write_bytes(data)
    paths = [str(tmp_path / name) for name in [*PATCH_FILES, "gone.bin"]]
    agent = SimpleNamespace(plugins=SimpleNamespace(filter=lambda p: p))
    job = Job(id="l", raw_yara="", submitted=0)
    sources = _add(_delete(_edit(PATCH_BASE)))
    options = livehunt.admission.options()
    base = sweep.SharedScanner(_members(PATCH_BASE), *_load_rest(options))
    patched = sweep.patch(
        base, 1 << 20, _members(sources), *_load_rest(options)
    )
    assert isinstance(patched, sweep.Patched)
    full = sweep.SharedScanner(_members(sources), *_load_rest(options))

    def scans(scanner):
        return [sweep.scan_file(agent, job, scanner, p) for p in paths]

    engine = sweep.Engine(patch_limit=1 << 20)
    try:
        engine.load(("v1",), _members(PATCH_BASE))
        engine.scan(b"", {})  # start the child
        engine.load(("v2",), _members(sources))
        assert engine.patched
        expected = scans(full)
        assert scans(engine) == scans(patched) == expected
    finally:
        engine.stop()
    assert all(set(found) == set(sources) for found, *_ in expected)
    gone = expected[-1][0]
    assert {(o.kind, o.reason[:12]) for o in gone.values()} == {
        (yarax.ERROR, "open_failed:")
    }


def _load_rest(options):
    yx = config.app_config.yarax
    return options, yx.scan_timeout, yx.match_cap_limit


@pytest.mark.parametrize("dies", ["building", "ready", "scanning"])
def test_an_engine_death_around_a_swap_costs_no_verdict(dies):
    engine = sweep.Engine(patch_limit=1 << 20)
    try:
        engine.load(("v1",), _members(PATCH_BASE))
        _engine_scans(engine)
        engine.load(("v2",), _members(_edit(PATCH_BASE)))
        assert engine.next is not None
        if dies == "ready":
            assert engine.next[1].poll(60)
        victim = engine.process if dies == "scanning" else engine.next[0]
        victim.kill()
        victim.join()
        if dies == "scanning":  # the next scan starts afresh
            _engine_scans(engine)
            assert not engine.patched and engine.next is None
        engine.load(("v2",), engine.searches)
        _engine_scans(engine)
        engine.load(("v3",), _members(_delete(_edit(PATCH_BASE))))
        _engine_scans(engine)
    finally:
        engine.stop()


def test_an_edit_does_not_wait_for_the_full_build():
    big = {
        k: f'rule r {{ strings: $a = "{k:06}needle" $b = /{k:06}[a-f]+x/ '
        "condition: any of them }"
        for k in range(1, 3001)
    }
    engine = sweep.Engine(patch_limit=1 << 20)
    try:
        started = time.monotonic()
        engine.load(("v1",), _members(big))
        engine.scan(b"x", {})
        cold = time.monotonic() - started
        blocked = []
        for version in range(3):  # a busy machine can hold up one of them
            started = time.monotonic()
            engine.load((version,), _members({**big, 1: PATCH_BASE[1]}))
            blocked.append(time.monotonic() - started)
            assert engine.patched
        assert min(blocked) < cold / 4, (blocked, cold)
        assert engine.scan(b"abc", {})[1].kind == yarax.MATCH
        assert engine.scan(b"000002needle", {})[2].kind == yarax.MATCH
    finally:
        engine.stop()


def test_livehunt_edits_stay_exact_across_a_swap(lh_env):
    db = lh_env.db
    ids = [create(name=f"r{i}", raw=V.format(i))["rule"]["id"] for i in (1, 2)]
    lh_env.add_files([("a.bin", b"V1 V2 V3")])
    lh_env.drain()
    try:
        update(ids[0], raw_yara=V.format(3))
        lh_env.add_files([("b.bin", b"V1 V2 V3")])
        lh_env.drain()
        assert livehunt._engine.patched
        livehunt._engine.next[0].kill()  # the full build dies mid-swap
        update(ids[1], enabled=False)
        lh_env.add_files([("c.bin", b"V1 V2 V3"), ("d.bin", b"V1")])
        lh_env.drain()
    finally:
        livehunt._engine.stop()
    assert [(c, v, k) for c, v, k, _ in outcomes(db)] == [
        (1, 2, "match"),
        (2, 3, "match"),
        (3, 4, "match"),
        (4, 4, "no_match"),
    ]
    found = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["matches"] for m in found] == [
        ["r1_r1:v1", "r2_r2:v2"],
        ["r1_r1:v3", "r2_r2:v2"],
        ["r1_r1:v3"],
    ]
    assert_sound(check_livehunt_invariant(db))


def test_livehunt_readded_raw_path_updates_match(lh_env):
    create("a", 'rule ra { strings: $a = "AAAA_FIRST" condition: $a }')
    create("b", 'rule rb { strings: $a = "BBBB_SECOND" condition: $a }')
    lh_env.add_files([("f.bin", b"AAAA_FIRST")])
    lh_env.drain()
    first = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["matches"] for m in first] == [["r1_a:ra"]]

    # Same raw path registered again with new content updates the match row.
    lh_env.add_files([("f.bin", b"BBBB_SECOND")])
    lh_env.drain()
    second = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["matches"] for m in second] == [["r2_b:rb"]]
    since = app.livehunt_matches(None, 10, first[0]["id"], ANON)["matches"]
    assert [m["matches"] for m in since] == [["r2_b:rb"]]

    # Same raw path added twice in one batch: the newer row supersedes
    # the other in the same commit, and only it is scanned.
    lh_env.add_files([("g.bin", b"AAAA_FIRST"), ("g.bin", b"BBBB_SECOND")])
    lh_env.drain()
    assert [o[2] for o in outcomes(lh_env.db)] == ["match"] * 3
    all_matches = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["matches"] for m in all_matches[-2:]] == [
        ["r2_b:rb"],
        ["r2_b:rb"],
    ]
    assert_sound(check_livehunt_invariant(lh_env.db))


def test_livehunt_readded_raw_path_without_match_drops_old_match(lh_env):
    create("a", 'rule ra { strings: $a = "AAAA_FIRST" condition: $a }')
    lh_env.add_files([("f.bin", b"AAAA_FIRST")])
    lh_env.drain()
    assert len(app.livehunt_matches(None, 10, None, ANON)["matches"]) == 1

    lh_env.add_files([("f.bin", b"clean content now")])
    lh_env.drain()
    assert app.livehunt_matches(None, 10, None, ANON)["matches"] == []
    assert_sound(check_livehunt_invariant(lh_env.db))


def test_livehunt_unchanged_rescan_keeps_match_id(lh_env):
    create("a", 'rule ra { strings: $a = "AAAA_FIRST" condition: $a }')
    lh_env.add_files([("f.bin", b"AAAA_FIRST")])
    lh_env.drain()
    first = app.livehunt_matches(None, 10, None, ANON)["matches"]
    lh_env.add_files([("f.bin", b"AAAA_FIRST")])
    lh_env.drain()
    again = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert [m["id"] for m in again] == [m["id"] for m in first]


def test_livehunt_newest_row_of_a_path_in_one_step_wins(lh_env, monkeypatch):
    """A row queued before its path was registered again stays in its
    step: when the file changes between the two scans, the newer row's
    outcome decides the match, whatever order they are scanned in."""
    create()
    lh_env.add_files([("f.bin", b"HIT")])
    claim = lh_env.db.lease("default")
    (path,) = claim.files
    (newer,) = lh_env.add_files([("f.bin", b"clean")])
    contents = [b"clean", b"HIT"]  # The newer row first, then the older.
    real = sweep.scan_file

    def scan_file(*args, **kwargs):
        Path(path).write_bytes(contents.pop(0))
        return real(*args, **kwargs)

    monkeypatch.setattr(sweep, "scan_file", scan_file)
    claim = claim._replace(files=[path, path], ids=[newer, *claim.ids])
    livehunt.scan_batch(
        tasks.Agent("default", lh_env.db), claim, lambda *a: None
    )
    assert app.livehunt_matches(None, 10, None, ANON)["matches"] == []


def test_a_batch_takes_ids_no_later_version_reuses(lh_env):
    assert create("one")["rule"]["id"] == 1
    failed = {}
    entries, version = livehunt.save_rules(
        lh_env.db,
        [
            dict(name="a", raw_yara=V.format(1)),
            dict(rule_id=99, raw_yara=V.format(9)),  # Deleted meanwhile.
            dict(name="b", raw_yara=V.format(2)),
        ],
        failed=failed,
    )
    assert [e["id"] for e in entries.values()] == [2, 3] and version == 3
    assert failed == {1: "The rule set was deleted meanwhile"}
    with lh_env.db.session() as session:
        assert (
            session.execute(
                text("SELECT last_value FROM livehuntversion_version_seq")
            ).scalar_one()
            == 3
        )
    livehunt.save_rule(lh_env.db, 3, delete=True)
    assert create("c", V.format(3))["rule"]["id"] == 5


def _commit(repo, files):
    """Write `files` (path: text, None to delete, or ("link", target))
    into the git work tree `repo` and commit them."""
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t"]
    # Not the machine's git config, which may set up LFS filters.
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    if not repo.exists():
        subprocess.run(
            ["git", "init", "-q", "-b", "main", str(repo)], check=True, env=env
        )
    for name, content in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if content is None:
            path.unlink()
        elif isinstance(content, tuple):
            path.symlink_to(content[1])
        else:
            path.write_text(content)
    subprocess.run([*git, "add", "-A"], check=True, env=env)
    subprocess.run([*git, "commit", "-qm", "edit"], check=True, env=env)


@pytest.fixture
def upstream(lh_env, tmp_path, monkeypatch):
    """A git source "up" of rules/*.yar, over file:// for the test."""
    monkeypatch.setattr(library, "PROTOCOLS", "file")
    monkeypatch.setattr(library, "check_url", lambda url: [])
    repo = tmp_path / "upstream"
    _commit(repo, {"rules/a.yar": V.format(1)})
    source = library.add_source(
        lh_env.db,
        "admin",
        name="up",
        url=f"file://{repo}",
        branch="main",
        glob="rules/*.yar",
        interval=0,
    )
    return SimpleNamespace(
        repo=repo, id=source, sync=lambda: library.sync(lh_env.db, source)
    )


def test_a_sync_saves_what_changed_upstream_as_one_version(
    lh_env, upstream, monkeypatch
):
    db = lh_env.db
    monkeypatch.setattr(library, "MAX_FILE", 200)
    _commit(
        upstream.repo,
        {
            "rules/bad.yar": "rule bad { condition: nope }",
            "rules/empty.yar": "\n",
            "rules/big.yar": "// " + "x" * 300,
            "rules/out.yar": ("link", "/etc/passwd"),
            "README.md": "not a rule",
        },
    )
    assert library.due(db) == [1]
    report = upstream.sync()
    assert report["changed"] == ["up/rules/a.yar"]
    assert list(report["failed"]) == ["up/rules/empty.yar", "up/rules/bad.yar"]
    assert report["failed"]["up/rules/bad.yar"].startswith("YARA-X rejects")
    assert report["skipped"] == {
        "rules/big.yar": "over 200 bytes",
        "rules/out.yar": "not a regular file",
    }
    assert library.due(db) == [] and report["version"] == 1

    assert upstream.sync()["version"] == 1  # Nothing changed.
    edited = V.format(1).replace("{", '{ meta: v = "2"', 1)
    _commit(upstream.repo, {"rules/a.yar": edited, "rules/c.yar": V.format(3)})
    report = upstream.sync()
    assert (report["version"], report["changed"]) == (
        2,
        ["up/rules/a.yar", "up/rules/c.yar"],
    )
    _commit(upstream.repo, {"rules/a.yar": None})
    assert upstream.sync()["removed"] == ["up/rules/a.yar"]

    listed = app.library_list(ANON)
    assert [r["name"] for r in listed["rules"]] == ["up/rules/c.yar"]
    assert "raw_yara" not in listed["rules"][0]
    assert listed["sources"][0]["report"]["removed"] == ["up/rules/a.yar"]
    assert "sources" not in library.listing(db, "bob", admin=False)
    events = app.library_log(1, ANON)
    assert [(e["version"], e["actor"]) for e in events] == [
        (1, "admin"),
        (2, "admin"),
        (3, "admin"),
    ]
    assert '+rule v1 { meta: v = "2"' in events[1]["diff"]
    assert events[2]["rule"] is None

    # Other saves may not take the source's names.
    report = library.save(db, {"up/rules/d.yar": V.format(4)}, "bob")
    assert report["failed"] == {
        "up/rules/d.yar": "Names under up/ are the source up's"
    }
    with pytest.raises(HTTPException, match="Names under up/"):
        create("up/rules/d.yar")
    library.edit_source(db, upstream.id, delete=True)
    assert livehunt.list_rules(db)["rules"] == []


def test_a_sync_runs_nothing_from_the_repository(
    lh_env, upstream, tmp_path, monkeypatch
):
    """No hook runs, from a git template or anywhere else, git config
    from the user or the environment is not read, and LFS pointers and
    submodules stay as they are."""
    pointer = "version https://git-lfs.github.com/spec/v1\n"
    _commit(
        upstream.repo,
        {
            ".gitattributes": "*.yar filter=lfs\n",
            ".gitmodules": '[submodule "s"]\n\tpath = s\n\turl = file:///x\n',
            "rules/lfs.yar": pointer,
        },
    )
    marker = tmp_path / "ran"
    hooks = tmp_path / "template" / "hooks"
    hooks.mkdir(parents=True)
    for name in ("reference-transaction", "post-checkout", "post-merge"):
        (hooks / name).write_text(f"#!/bin/sh\ntouch {marker}\n")
        (hooks / name).chmod(0o755)
    monkeypatch.setenv("GIT_TEMPLATE_DIR", str(hooks.parent))
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f"[core]\n\thooksPath = {hooks}\n")
    monkeypatch.setenv("HOME", str(home))
    nowhere = {"url.file:///nowhere/.insteadOf": "file://"}
    for i, (key, value) in enumerate(nowhere.items()):
        monkeypatch.setenv(f"GIT_CONFIG_KEY_{i}", key)
        monkeypatch.setenv(f"GIT_CONFIG_VALUE_{i}", value)
    monkeypatch.setenv("GIT_CONFIG_COUNT", str(len(nowhere)))
    report = upstream.sync()
    assert report["changed"] == ["up/rules/a.yar"]
    assert list(report["failed"]) == ["up/rules/lfs.yar"]
    assert not marker.exists()


@pytest.mark.parametrize(
    "files, error",
    [
        # Compressed, it is still over the cap.
        ({"rules/big.bin": os.urandom(400_000).hex()}, "The fetch went"),
        # Small to fetch, but many paths of one blob.
        (
            {f"rules/{i}.yar": "// " + "x" * 2000 for i in range(150)},
            "The files that match go",
        ),
    ],
)
def test_a_sync_gives_up_a_repository_over_the_size_cap(
    lh_env, upstream, monkeypatch, files, error
):
    monkeypatch.setenv("LIBRARY_MAX_BYTES", "200000")
    config.app_config.library.clear_cache()
    _commit(upstream.repo, files)
    try:
        report = upstream.sync()
    finally:
        monkeypatch.delenv("LIBRARY_MAX_BYTES")
        config.app_config.library.clear_cache()
    assert report == {
        "error": f"The sync failed: {error} over library.max_bytes"
    }
    assert livehunt.list_rules(lh_env.db)["rules"] == []


@pytest.mark.parametrize(
    "url, addresses, error",
    [
        ("http://example.test/r.git", ["93.184.216.34"], "https://"),
        ("https://u@example.test/r.git", ["93.184.216.34"], "https://"),
        ("https://example.test/r.git", ["10.0.0.1"], "not public"),
        ("https://example.test/r.git", ["::ffff:127.0.0.1"], "not public"),
        ("https://example.test/r.git", ["93.184.216.34"], None),
    ],
)
def test_a_source_must_be_a_public_https_host(
    url, addresses, error, monkeypatch
):
    found = [(None, None, None, None, (a, 443)) for a in addresses]
    monkeypatch.setattr(
        library.webhooks.socket, "getaddrinfo", lambda *a, **k: found
    )
    if error:
        with pytest.raises(ValueError, match=error):
            library.check_url(url)
    else:
        assert library.check_url(url) == [
            "-c",
            "http.curloptResolve=example.test:443:93.184.216.34",
        ]


def test_a_branch_is_never_an_option():
    with pytest.raises(ValueError, match="pattern"):
        schema.LibrarySourceSchema(
            name="s", url="https://x.test/r", branch="--tags"
        )


def test_a_failed_sync_reports_a_fixed_reason(lh_env, upstream):
    with lh_env.db.session() as session:
        session.get(library.LibrarySource, upstream.id).branch = "gone"
        session.commit()
    error = "The sync failed: git failed, see the daemon's log"
    assert upstream.sync() == {"error": error}


def _during_sync(monkeypatch, act):
    """Run act() inside the next sync, after it read the source."""
    real = library.files

    def racing(*args):
        act()
        return real(*args)

    monkeypatch.setattr(library, "files", racing)


def test_a_source_cannot_be_deleted_while_it_syncs(
    lh_env, upstream, monkeypatch
):
    seen = []

    def delete():
        with pytest.raises(HTTPException) as caught:
            app.library_delete_source(upstream.id)
        seen.append(caught.value.status_code)

    _during_sync(monkeypatch, delete)
    assert "error" not in upstream.sync() and seen == [409]
    names = [r["name"] for r in livehunt.list_rules(lh_env.db)["rules"]]
    assert names == ["up/rules/a.yar"]
    library.edit_source(lh_env.db, upstream.id, delete=True)
    assert livehunt.list_rules(lh_env.db)["rules"] == []


def test_a_sync_asked_during_a_sync_is_kept(lh_env, upstream, monkeypatch):
    _during_sync(
        monkeypatch, lambda: library.edit_source(lh_env.db, upstream.id)
    )
    upstream.sync()
    assert library.due(lh_env.db) == [upstream.id]


def test_an_unchanged_name_may_be_put_back(lh_env, upstream):
    upstream.sync()
    rule = livehunt.list_rules(lh_env.db)["rules"][0]
    assert update(rule["id"], name=rule["name"], enabled=False)["rule"]
    with pytest.raises(HTTPException, match="Names under up/"):
        update(rule["id"], name="up/other.yar")


def test_a_source_name_is_not_one_rule_sets_already_use(lh_env, upstream):
    library.save(lh_env.db, {"new/a.yar": V.format(7)}, "bob")
    fields = dict(name="new", url="https://x.test/r", glob="*.yar")
    with pytest.raises(library.SourceError, match="new/"):
        library.add_source(lh_env.db, "admin", **fields)


def test_an_import_reads_the_source_names_once(lh_env, upstream):
    queries = []
    event.listen(
        lh_env.db.engine,
        "before_cursor_execute",
        lambda *args: queries.append(args[2]),
    )
    names = {f"d/{i}.yar": V.format(i) for i in range(20)}
    library.save(lh_env.db, names, "bob")
    assert sum("librarysource" in q for q in queries) == 1


def test_a_git_that_dies_mid_stream_fails_the_sync(
    lh_env, upstream, monkeypatch
):
    _commit(
        upstream.repo, {"rules/b.yar": V.format(2), "rules/c.yar": V.format(3)}
    )
    real = library._git

    def dying(repo, args, **run):
        if args[0] != "cat-file":
            return real(repo, args, **run)
        cut = f"git --git-dir={repo} cat-file --batch | head -c 60"
        return subprocess.Popen(["sh", "-c", cut], **run)

    monkeypatch.setattr(library, "_git", dying)
    error = "The sync failed: git failed, see the daemon's log"
    assert upstream.sync() == {"error": error}
    assert livehunt.list_rules(lh_env.db)["rules"] == []


def test_no_library_search_without_an_agent(lh_env, monkeypatch):
    library.save(lh_env.db, {"r": V.format(1)}, "bob")
    monkeypatch.setattr(lh_env.db, "get_active_agents", lambda: {})
    monkeypatch.setattr(library, "_search", lambda *a: 1 / 0)
    assert library.search_pending(lh_env.db) is False


def test_a_skipped_file_keeps_the_rule_set_it_had(
    lh_env, upstream, monkeypatch
):
    # Too big now, or not UTF-8: not gone upstream, so not deleted.
    assert upstream.sync()["changed"] == ["up/rules/a.yar"]
    monkeypatch.setattr(library, "MAX_FILE", 100)
    _commit(upstream.repo, {"rules/a.yar": "// " + "x" * 200})
    report = upstream.sync()
    assert report["skipped"] == {"rules/a.yar": "over 100 bytes"}
    assert report["removed"] == []
    names = [r["name"] for r in livehunt.list_rules(lh_env.db)["rules"]]
    assert names == ["up/rules/a.yar"]


def test_an_import_cannot_take_another_users_rule_set(lh_env, monkeypatch):
    # Checked under the import's lock: bob's rule set may have appeared
    # after alice's request was let in.
    library.import_rules(lh_env.db, {"r": V.format(1)}, "bob", None, "bob")
    report = library.import_rules(
        lh_env.db, {"r": V.format(2)}, "alice", None, "alice"
    )
    assert report["failed"] == {
        "r": "A rule set of another user has this name"
    }
    (rule,) = livehunt.list_rules(lh_env.db)["rules"]
    assert (rule["owner"], rule["raw_yara"]) == ("bob", V.format(1))
    # The API refuses the whole import while it can tell, so a caller
    # never half-imports.
    roles = [app.UserRole.can_manage_queries]
    monkeypatch.setattr(app, "get_user_roles", lambda user: roles)
    alice = app.User({"preferred_username": "alice"})
    data = schema.LibraryImportSchema(rules={"r": V.format(2), "s": HIT})
    with pytest.raises(HTTPException, match="another user"):
        app.library_import(data, alice)
    assert [r["name"] for r in livehunt.list_rules(lh_env.db)["rules"]] == [
        "r"
    ]
    # An admin imports over anyone's.
    report = library.import_rules(
        lh_env.db, {"r": V.format(2)}, "admin", None, None
    )
    assert report["changed"] == ["r"]


def test_a_rule_sets_history_shows_only_its_webhooks_origin(
    lh_env, monkeypatch
):
    public = [(2, 1, 6, "", ("93.184.216.34", 80))]
    monkeypatch.setattr(webhooks.socket, "getaddrinfo", lambda *a, **k: public)
    rule = create("r", webhook="https://hook.test/secret/FIXTURE")["rule"]
    update(rule["id"], webhook="")
    events = app.library_log(rule["id"], ANON)
    assert len(events) == 2
    assert "FIXTURE" not in json.dumps(events)
    assert events[0]["rule"]["webhook"] == "https://hook.test:443"


def test_a_git_that_stalls_fails_the_sync_in_time(
    lh_env, upstream, monkeypatch
):
    real = library._git

    def stalling(repo, args, **run):
        if args[0] != "cat-file":
            return real(repo, args, **run)
        return subprocess.Popen(["sleep", "30"], **run)

    monkeypatch.setattr(library, "_git", stalling)
    monkeypatch.setenv("LIBRARY_FETCH_TIMEOUT", "1")
    config.app_config.library.clear_cache()
    started = time.monotonic()
    error = "The sync failed: git went over library.fetch_timeout"
    assert upstream.sync() == {"error": error}
    assert time.monotonic() - started < 10


@pytest.mark.parametrize("last", [b"HIT", b"clean"])
def test_livehunt_a_late_step_leaves_the_newer_rows_match(
    lh_env, monkeypatch, last
):
    """A step still holds a path's older row when another worker settles
    the newer one: the match row stays as the newer row left it."""
    first = b"clean" if last == b"HIT" else b"HIT"
    create()
    lh_env.add_files([("f.bin", first)])
    agent = tasks.Agent("default", lh_env.db)
    slow = lh_env.db.lease("default")
    acknowledge = lh_env.db.acknowledge_batch

    def acknowledge_last(*args, **kwargs):
        monkeypatch.setattr(lh_env.db, "acknowledge_batch", acknowledge)
        lh_env.add_files([("f.bin", last)])
        newer = lh_env.db.lease("default")
        livehunt.scan_batch(agent, newer, lambda *a: None)
        return acknowledge(*args, **kwargs)

    monkeypatch.setattr(lh_env.db, "acknowledge_batch", acknowledge_last)
    livehunt.scan_batch(agent, slow, lambda *a: None)
    found = app.livehunt_matches(None, 10, None, ANON)["matches"]
    assert len(found) == (last == b"HIT")
    assert_sound(check_livehunt_invariant(lh_env.db))
