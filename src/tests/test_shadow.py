"""Shadow mode end to end, without PostgreSQL: admission, the
hand-over from the libyara worker, the YARA-X scan task, the supervisor,
and the accounting that decides whether a shadow run is complete."""

import json
import logging
import os
import time
import types
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlmodel import SQLModel, col, select, update

from .. import app, scanworker, shadow, tasks
from ..config import app_config
from ..db import Database
from ..jobqueue import StepTimeout
from ..lib import yarax
from ..lib.ursadb import UrsaDb
from ..models.job import Job, JobStatus
from ..models.yarax import YaraxBatch, YaraxJob, YaraxOutcome, YaraxRuleset
from ..plugins import PluginManager
from ..schema import QueryRequestSchema
from .conftest import reset_database

RULE = 'rule marker { strings: $a = "MARKER_ABC" condition: $a }'


@pytest.fixture
def local_batch(monkeypatch, tmp_path):
    """Run the scan loop with a leased batch and capture its commit."""

    def run(files, source=RULE, modules=None, db=None):
        scanner = yarax.FileScanner(yarax.compile_rules(source).rules)
        scanner.record_modules = modules
        batch = SimpleNamespace(
            state=shadow.QUEUED,
            files=len(files),
            manifest_sha256=shadow.manifest_digest(files),
            ruleset_id=1,
        )
        db = db or SimpleNamespace()
        leased = SimpleNamespace(
            exec=lambda query: SimpleNamespace(
                first=lambda: (batch, "job", source)
            )
        )
        session = getattr(
            db, "session", lambda: pytest.fail("unexpected query")
        )
        contexts = iter([lambda: nullcontext(leased)])
        with monkeypatch.context() as patch:
            patch.setattr(
                db, "session", lambda: next(contexts, session)(), raising=False
            )
            state = SimpleNamespace(
                db=db,
                cache=SimpleNamespace(get=lambda *args: scanner),
                plugins=PluginManager("", None),
                slot=scanworker.Slot(),
                journal=scanworker.Journal(str(tmp_path / "local-journal")),
            )
            results = []
            patch.setattr(scanworker, "_state", state)
            patch.setattr(
                shadow,
                "commit",
                lambda db, bid, result, *args: results.append(result),
            )
            scanworker.scan_batch(1, "default", files, {})
        (result,) = results
        return result

    return run


def test_scan_batch_reads_file_limits_once_and_picks_up_changes(
    local_batch, tmp_path, monkeypatch
):
    class Config:
        reads = 0
        size = 0

        @property
        def yarax(self):
            self.reads += 1
            return SimpleNamespace(hard_timeout=180, max_file_size=self.size)

    config = Config()
    monkeypatch.setattr(scanworker, "app_config", config)
    files = [str(tmp_path / name) for name in ("first", "second")]
    for name in files:
        with open(name, "wb") as handle:
            handle.write(b"MARKER_ABC")
    assert local_batch(files).counts[yarax.MATCH] == 2
    assert config.reads == 1
    config.size = 1
    result = local_batch(files)
    assert config.reads == 2
    assert [row["reason"] for row in result.rows] == ["size_budget"] * 2


def configure(monkeypatch, **values):
    values.setdefault("mode", "shadow")
    for key, value in values.items():
        monkeypatch.setenv(f"YARAX_{key.upper()}", str(value))
    app_config.yarax.clear_cache()


@pytest.fixture
def env(database_url, monkeypatch, tmp_path):
    db = Database()
    db.engine = create_engine(database_url)
    reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    # No memory of compiles that gave no answer, unless a test asks.
    monkeypatch.setattr(shadow, "_unavailable_until", {})
    configure(monkeypatch, compile_retry_after=0)

    class Queued:
        """The batches a YARA-X worker could take now, as deliveries."""

        def _free(self):
            with db.session() as session:
                return session.exec(
                    select(YaraxBatch)
                    .where(YaraxBatch.state == shadow.QUEUED)
                    .where(col(YaraxBatch.lease_until).is_(None))
                    .order_by(YaraxBatch.id)
                ).all()

        def _entries(self):
            return [
                (
                    batch.group_id,
                    scanworker.scan_batch,
                    (
                        batch.id,
                        batch.group_id,
                        batch.payload["files"],
                        batch.payload["verdicts"],
                    ),
                )
                for batch in self._free()
            ]

        def __len__(self):
            return len(self._free())

        def __eq__(self, other):
            return self._entries() == other

        def __getitem__(self, index):
            return self._entries()[index]

        def __iter__(self):
            return iter(self._entries())

        def pop(self):
            """A worker takes the batch: it is no longer free."""
            batch_id, files, verdicts = shadow.lease_batch(db, "default")
            return (
                "default",
                scanworker.scan_batch,
                (batch_id, "default", files, verdicts),
            )

        def clear(self):
            """Workers took them, and went away with them."""
            while shadow.lease_batch(db, "default"):
                pass

    queued = Queued()
    monkeypatch.setattr(scanworker.tempfile, "tempdir", str(tmp_path))
    state = scanworker.ProcessState(db)
    state.journal = scanworker.Journal(str(tmp_path / "journal"))
    monkeypatch.setattr(scanworker, "_state", state)

    samples = tmp_path / "samples"
    samples.mkdir()

    def sample(name, content):
        path = samples / name
        path.write_bytes(content)
        return str(path)

    def job(raw_yara=RULE, total_files=0, status=JobStatus.processing):
        with db.session() as session:
            row = Job(
                id=f"JOB{len(session.exec(select(Job)).all())}",
                status=status,
                rule_name="marker",
                rule_author="tester",
                raw_yara=raw_yara,
                submitted=0,
                files_limit=0,
                reference="",
                files_processed=0,
                files_matched=0,
                files_in_progress=0,
                total_files=total_files,
                files_errored=0,
                taints=[],
                datasets_left=0,
                total_datasets=0,
                agents_left=1,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
        # What create_search_task does for a real submission.
        admission = shadow.admit(db, raw_yara)
        if admission.ruleset_id is not None:
            with db.session() as session:
                session.add(
                    YaraxJob(
                        job_id=row.internal_id,
                        ruleset_id=admission.ruleset_id,
                    )
                )
                session.commit()
        return row

    def rows(model):
        with db.session() as session:
            return session.exec(select(model).order_by(model.id)).all()

    def rows_of(model):
        with db.session() as session:
            return session.exec(select(model)).all()

    def run_queued():
        while True:
            leased = shadow.lease_batch(db, "default")
            if leased is None:
                return
            scanworker.scan_batch(leased[0], "default", *leased[1:])

    yield SimpleNamespace(
        db=db,
        state=state,
        queued=queued,
        sample=sample,
        job=job,
        rows=rows,
        rows_of=rows_of,
        run_queued=run_queued,
    )
    app_config.yarax.clear_cache()
    db.engine.dispose()


def libyara_agent(env):
    agent = object.__new__(tasks.Agent)
    agent.db = env.db
    agent.plugins = PluginManager("", env.db)
    agent.group_id = "default"
    return agent


def shadow_scan(env, job, files, verdicts=None, key="it:0"):
    shadow.hand_over(env.db, "default", job, key, files, verdicts or {})
    env.run_queued()
    return env.rows(YaraxBatch)[-1]


# Submission


def test_off_by_default_and_then_nothing_happens(env, monkeypatch):
    configure(monkeypatch, mode="off")
    assert shadow.admit(env.db, RULE) == shadow.Admission(None, None)
    shadow.hand_over(env.db, "default", env.job(), "it:0", ["/x"], {})
    assert env.rows(YaraxRuleset) == [] and env.rows(YaraxBatch) == []
    assert env.queued == []


def test_rule_is_compiled_once_at_submission(env, monkeypatch):
    first = shadow.admit(env.db, RULE)
    (ruleset,) = env.rows(YaraxRuleset)
    assert first == shadow.Admission(ruleset.id, None)
    assert ruleset.status == "compiled"
    assert ruleset.engine_version == yarax.engine_version()
    # Without a signing key the database is not given the artifact.
    assert ruleset.compiled is None and ruleset.compiled_mac is None

    def no_compile(*args, **kwargs):
        raise AssertionError("compiled a second time")

    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    assert shadow.admit(env.db, RULE) == first
    assert len(env.rows(YaraxRuleset)) == 1


def test_artifact_is_stored_signed_when_there_is_a_key(env, monkeypatch):
    configure(monkeypatch, artifact_key="not in the database")
    shadow.admit(env.db, RULE)
    (ruleset,) = env.rows(YaraxRuleset)
    assert (
        ruleset.compiled_sha256
        == yarax.hashlib.sha256(ruleset.compiled).hexdigest()
    )
    assert ruleset.compiled_mac == yarax.artifact_mac(
        "not in the database",
        ruleset.source_sha256,
        ruleset.engine_version,
        ruleset.options,
        ruleset.compiled,
    )


def test_rejected_rule_is_recorded_with_the_reason(env):
    bad = 'include "x.yar"\n' + RULE
    admission = shadow.admit(env.db, bad)
    assert "include statements not allowed" in admission.error
    (ruleset,) = env.rows(YaraxRuleset)
    assert (ruleset.status, ruleset.compiled) == ("rejected", None)
    assert shadow.admit(env.db, bad) == admission
    # No artifact, so no batch ever reaches a YARA-X worker.
    shadow.hand_over(env.db, "default", env.job(bad), "it:0", ["/x"], {})
    assert env.rows(YaraxBatch) == [] and env.queued == []


def test_rule_that_takes_too_long_to_compile_is_not_remembered(
    env, monkeypatch
):
    configure(monkeypatch, compile_timeout=1)
    real_run = yarax.subprocess.run

    def stuck_compiler(command, **kwargs):
        # A compiler that never comes back.
        return real_run(
            [command[0], "-c", "import time; time.sleep(60)"], **kwargs
        )

    monkeypatch.setattr(yarax.subprocess, "run", stuck_compiler)
    started = time.monotonic()
    admission = shadow.admit(env.db, RULE)
    assert time.monotonic() - started < 10
    assert admission.error is None
    assert "did not compile within 1 seconds" in admission.unavailable
    assert env.rows(YaraxRuleset) == []


def test_compiler_that_crashes_is_not_a_verdict_on_the_rule(env, monkeypatch):
    real_run = yarax.subprocess.run

    def crashing_compiler(command, **kwargs):
        return real_run([command[0], "-c", "import os; os.abort()"], **kwargs)

    monkeypatch.setattr(yarax.subprocess, "run", crashing_compiler)
    admission = shadow.admit(env.db, RULE)
    assert admission.error is None and admission.ruleset_id is None
    assert "compiler failed" in admission.unavailable
    assert env.rows(YaraxRuleset) == []
    # Once the compiler works again, the same rule gets compiled.
    monkeypatch.setattr(yarax.subprocess, "run", real_run)
    assert shadow.admit(env.db, RULE).ruleset_id is not None
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_damaged_reply_is_not_a_verdict_either(env, monkeypatch):
    real_run = yarax.subprocess.run

    def truncated(command, **kwargs):
        done = real_run(command, **kwargs)
        done.stdout = done.stdout[:-5]
        return done

    monkeypatch.setattr(yarax.subprocess, "run", truncated)
    assert "damaged" in shadow.admit(env.db, RULE).unavailable
    assert env.rows(YaraxRuleset) == []


def test_unavailable_compiler_never_fails_a_submission(env, monkeypatch):
    def nothing(*args, **kwargs):
        raise yarax.CompileUnavailable("stuck")

    monkeypatch.setattr(yarax, "compile_isolated", nothing)
    response = submit(env, monkeypatch, RULE)
    assert env.db.get_job(response.query_hash).raw_yara == RULE
    assert env.rows(YaraxRuleset) == []


def test_unavailable_compiler_under_strict_submit_is_retryable(
    env, monkeypatch
):
    configure(monkeypatch, strict_submit="true")

    def nothing(*args, **kwargs):
        raise yarax.CompileUnavailable("stuck")

    monkeypatch.setattr(yarax, "compile_isolated", nothing)
    with pytest.raises(HTTPException) as refused:
        submit(env, monkeypatch, RULE)
    assert refused.value.status_code == 503
    assert refused.value.headers == {"Retry-After": "30"}
    assert env.rows(YaraxRuleset) == []


def test_rule_that_timed_out_is_not_recompiled_for_a_while(env, monkeypatch):
    configure(monkeypatch, compile_retry_after=600)
    calls = []

    def stuck(*args, **kwargs):
        calls.append(1)
        raise yarax.CompileUnavailable("stuck")

    monkeypatch.setattr(yarax, "compile_isolated", stuck)
    assert shadow.admit(env.db, RULE).unavailable == "stuck"
    assert shadow.admit(env.db, RULE).unavailable == "stuck"
    assert len(calls) == 1
    # Other rules are not affected, and the memory runs out.
    assert shadow.admit(env.db, RULE + " ").unavailable == "stuck"
    assert len(calls) == 2
    configure(monkeypatch, compile_retry_after=0)
    shadow._unavailable_until.clear()
    shadow.admit(env.db, RULE)
    shadow.admit(env.db, RULE)
    assert len(calls) == 4


def test_compiler_that_cannot_be_started_is_unavailable(env, monkeypatch):
    def no_fork(*args, **kwargs):
        raise BlockingIOError("cannot fork")

    monkeypatch.setattr(yarax.subprocess, "run", no_fork)
    assert "could not start" in shadow.admit(env.db, RULE).unavailable


def test_skipped_admission_is_reported_as_unavailable(env, monkeypatch):
    def nothing(*args, **kwargs):
        raise yarax.CompileUnavailable("stuck")

    monkeypatch.setattr(yarax, "compile_isolated", nothing)
    response = submit(env, monkeypatch, RULE)
    report = shadow.report(env.db, response.query_hash)
    assert (report["status"], report["unavailable"]) == (
        "unavailable",
        "stuck",
    )
    assert report["ruleset"] is None
    # Nothing is handed over for such a job.
    job = env.db.get_job(response.query_hash)
    shadow.hand_over(env.db, "default", job, "it:0", ["/x"], {})
    assert env.rows(YaraxBatch) == []


def test_compiles_in_flight_are_bounded(env, monkeypatch):
    configure(monkeypatch, compile_concurrency=1)
    slots = shadow.compile_slots()
    assert slots.acquire(blocking=False)
    try:

        def no_compile(*args, **kwargs):
            raise AssertionError("compiled past the limit")

        monkeypatch.setattr(yarax, "compile_isolated", no_compile)
        admission = shadow.admit(env.db, RULE)
        assert admission.ruleset_id is None and admission.error is None
        assert "too many" in admission.unavailable
        assert env.rows(YaraxRuleset) == []
    finally:
        slots.release()
    monkeypatch.undo()
    assert shadow.admit(env.db, RULE).ruleset_id is not None
    # The slot is given back after a compile, even a failing one.
    assert shadow.compile_slots().acquire(blocking=False)


def test_compile_child_has_a_cpu_limit(monkeypatch):
    seen = {}
    real_run = yarax.subprocess.run

    def spy(command, **kwargs):
        seen.update(json.loads(kwargs["input"]))
        return real_run(command, **kwargs)

    monkeypatch.setattr(yarax.subprocess, "run", spy)
    yarax.compile_isolated(RULE, timeout=7.5)
    assert seen["cpu"] == 8


def test_compile_child_sets_rlimit_cpu(monkeypatch):
    import io
    import resource

    limits = []
    monkeypatch.setattr(
        resource,
        "setrlimit",
        lambda which, value: limits.append((which, value)),
    )
    request = json.dumps(
        {
            "source": RULE,
            "options": yarax.Options().key(),
            "memory": 0,
            "cpu": 12,
        }
    ).encode()
    out = io.BytesIO()
    monkeypatch.setattr(
        yarax.sys,
        "stdin",
        types.SimpleNamespace(buffer=io.BytesIO(request)),
    )
    monkeypatch.setattr(yarax.sys, "stdout", types.SimpleNamespace(buffer=out))
    yarax._compile_child()
    assert limits == [(resource.RLIMIT_CPU, (12, 12))]
    assert out.getvalue().startswith(b'{"ok": true')


def test_submission_ties_the_job_to_its_ruleset(env, monkeypatch):
    response = submit(env, monkeypatch, RULE)
    job = env.db.get_job(response.query_hash)
    (link,) = env.rows_of(YaraxJob)
    (ruleset,) = env.rows(YaraxRuleset)
    assert (link.job_id, link.ruleset_id) == (job.internal_id, ruleset.id)

    # The operator changes how rules are compiled. A new submission of
    # the same source gets a new ruleset, the old job keeps its own.
    configure(monkeypatch, legacy_regex="true")
    second = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    assert len(env.rows(YaraxRuleset)) == 2
    assert shadow.job_ruleset(env.db, job).id == ruleset.id
    assert shadow.job_ruleset(env.db, second).id != ruleset.id
    assert "true" in shadow.report(env.db, second.id)["ruleset"]["options"]
    assert "false" in shadow.report(env.db, job.id)["ruleset"]["options"]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("false", False),
        ("0", False),
        ("False", False),
        ("no", False),
        ("true", True),
        ("1", True),
        (" TRUE ", True),
    ],
)
def test_boolean_settings_mean_what_they_say(monkeypatch, text, expected):
    configure(monkeypatch, strict_submit=text, legacy_regex=text)
    try:
        assert app_config.yarax.strict_submit is expected
        assert app_config.yarax.legacy_regex is expected
    finally:
        app_config.yarax.clear_cache()


def test_boolean_setting_with_a_typo_is_refused(monkeypatch):
    configure(monkeypatch, strict_submit="flase")
    try:
        with pytest.raises(ValueError):
            _ = app_config.yarax.strict_submit
        # The startup check in config.py reads everything at once.
        with pytest.raises(ValueError):
            app_config.yarax.read()
    finally:
        app_config.yarax.clear_cache()


def test_strict_submit_false_does_not_reject(env, monkeypatch):
    configure(monkeypatch, strict_submit="false")
    assert submit(env, monkeypatch, ONLY_LIBYARA).query_hash


def submit(env, monkeypatch, raw_yara):
    monkeypatch.setattr(app, "db", env.db)
    # One pinned dataset, so the search waits for a worker.
    monkeypatch.setattr(
        UrsaDb, "searchable_datasets", lambda self, taints=None: ["dataset"]
    )
    env.db.register_active_agent("default", "fake://ursa", {}, [])
    request = QueryRequestSchema(raw_yara=raw_yara, taints=[], method="query")
    user = app.User(None)
    return app.query(request, user)


# libyara accepts this rule. YARA-X does not: a single-byte pattern is slow.
ONLY_LIBYARA = (
    'rule r { strings: $a = "MARKER_ABC" $b = { 00 } condition: $a and $b }'
)


def test_yarax_rejection_does_not_stop_a_submission_by_default(
    env, monkeypatch
):
    response = submit(env, monkeypatch, ONLY_LIBYARA)
    assert env.db.get_job(response.query_hash).raw_yara == ONLY_LIBYARA
    assert env.rows(YaraxRuleset)[0].status == "rejected"
    report = shadow.report(env.db, response.query_hash)
    assert report["status"] == "rejected"
    assert "slow pattern" in report["ruleset"]["error"]


def test_strict_submit_fails_fast(env, monkeypatch):
    configure(monkeypatch, strict_submit="true")
    with pytest.raises(HTTPException) as refused:
        submit(env, monkeypatch, ONLY_LIBYARA)
    assert refused.value.status_code == 400
    assert "slow pattern" in refused.value.detail
    assert env.rows(Job) == []
    # A rule both engines accept still goes through.
    assert submit(env, monkeypatch, RULE).query_hash


def test_rule_the_engines_read_differently_is_refused(env, monkeypatch):
    with pytest.raises(HTTPException) as refused:
        submit(
            env,
            monkeypatch,
            RULE.replace(" condition", " xor fullword condition"),
        )
    assert refused.value.status_code == 400
    assert "marker: $a uses xor with fullword" in refused.value.detail
    assert env.rows(Job) == []
    # Parse says the same as a search would.
    parse = QueryRequestSchema(
        raw_yara=RULE.replace(" condition", " xor fullword condition"),
        taints=[],
        method="parse",
    )
    with pytest.raises(HTTPException) as refused:
        app.query(parse, app.User(None))
    assert refused.value.status_code == 400
    encoded = RULE.replace(" condition", ' $b = "MARKER_ABC" base64 condition')
    assert submit(env, monkeypatch, encoded).warnings == [
        "marker: $b uses base64, where libyara has false positives that "
        "YARA-X doesn't"
    ]
    assert submit(env, monkeypatch, RULE).warnings == []


# The libyara side


def test_libyara_worker_reports_its_verdict_for_every_file(env):
    hit = env.sample("hit", b"..MARKER_ABC..")
    miss = env.sample("miss", b"nothing")
    gone = str(env.sample("gone", b"x")) + ".deleted"
    job = env.job()
    job.submitted = int(time.time()) + 5
    verdicts = {}
    libyara_agent(env).execute_yara(job, [hit, miss], verdicts)
    assert verdicts == {hit: ["marker"]}
    assert shadow.libyara_side(hit, verdicts) == ("match", ["marker"])
    assert shadow.libyara_side(miss, verdicts) == ("no_match", [])
    # A file libyara could not scan fails its batch: such a batch is not
    # counted, and so never handed to YARA-X either.
    with pytest.raises(tasks.ScanError):
        libyara_agent(env).execute_yara(job, [hit, gone], {})


def test_match_context_skips_private_strings():
    import yara

    rule = yara.compile(
        source="""rule r {
            strings:
                $a = "abc" private
                $b = "def"
            condition:
                $a and $b
        }
        rule p { strings: $p = "abc" private condition: $p }"""
    )
    data = b"..abc..def.."
    context = tasks.get_match_contexts(data, rule.match(data=data))
    assert context == {"r": {"$b": context["r"]["$b"]}, "p": {}}


def test_hand_over_failure_never_reaches_the_libyara_path(env, monkeypatch):
    def broken(*args):
        raise RuntimeError("the database is down")

    job = env.job()
    monkeypatch.setattr(shadow, "job_ruleset", broken)
    shadow.hand_over(env.db, "default", job, "it:0", ["/x"], {})

    # The one thing it lets through is the step's own timeout.
    def timed_out(*args):
        raise StepTimeout("libyara batch took too long")

    monkeypatch.setattr(shadow, "job_ruleset", timed_out)
    with pytest.raises(StepTimeout):
        shadow.hand_over(env.db, "default", job, "it:0", ["/x"], {})


def test_full_queue_is_not_made_longer(env, monkeypatch):
    configure(monkeypatch, max_queued_batches=2)
    job = env.job(total_files=6, status=JobStatus.done)
    for position in range(3):
        shadow.hand_over(
            env.db, "default", job, f"it:{position}", ["/a", "/b"], {}
        )
    assert len(env.queued) == 2 and len(env.rows(YaraxBatch)) == 2
    env.queued.clear()
    report = shadow.report(env.db, job.id)
    assert (report["status"], report["never_handed_over"]) == ("incomplete", 2)


def test_batch_is_queued_as_a_row_with_what_a_worker_needs(env):
    job = env.job(total_files=2)
    verdicts = {"/a": ["marker"]}
    shadow.hand_over(env.db, "default", job, "it:0", ["/a", "/b"], verdicts)
    (batch,) = env.rows(YaraxBatch)
    assert (batch.group_id, batch.state) == ("default", "queued")
    assert batch.payload == {"files": ["/a", "/b"], "verdicts": verdicts}
    # One worker gets it. Another one gets it only once the first one's
    # lease has run out (it went away with its daemon).
    assert shadow.lease_batch(env.db, "default") == (
        batch.id,
        ["/a", "/b"],
        verdicts,
    )
    assert shadow.lease_batch(env.db, "default") is None
    assert shadow.lease_batch(env.db, "other") is None
    with env.db.session() as session:
        session.execute(
            update(YaraxBatch).values(lease_until=env.db.now() - 1)
        )
        session.commit()
    assert shadow.lease_batch(env.db, "default")[0] == batch.id


def test_closed_batch_drops_its_payload(env):
    hit = env.sample("hit", b"..MARKER_ABC..")
    batch = shadow_scan(env, env.job(total_files=1), [hit], {hit: ["marker"]})
    assert (batch.state, batch.payload, batch.lease_until) == (
        "committed",
        None,
        None,
    )


# The YARA-X side


def test_batch_gets_one_outcome_per_file(env):
    hit = env.sample("hit", b"..MARKER_ABC..")
    miss = env.sample("miss", b"nothing")
    empty = env.sample("empty", b"")
    gone = env.sample("gone", b"x") + ".deleted"
    job = env.job(total_files=4)
    files = [hit, miss, empty, gone]
    batch = shadow_scan(
        env, job, files, {hit: ["marker"], gone: shadow.LIBYARA_ERROR}
    )

    assert batch.state == shadow.COMMITTED and batch.files == 4
    assert (batch.n_match, batch.n_no_match, batch.n_error) == (1, 2, 1)
    assert batch.n_disagree == 0
    assert batch.bytes_scanned == 14 + 7 + 0
    by_file = {row.file: row for row in env.rows(YaraxOutcome)}
    # Agreeing no-matches are only counted. Everything else has a row.
    assert set(by_file) == {hit, gone}
    assert by_file[hit].rules == ["marker"]
    assert (
        by_file[hit].sha256
        == yarax.hashlib.sha256(b"..MARKER_ABC..").hexdigest()
    )
    assert by_file[hit].context["marker"]["$a"]["matching"]
    assert (by_file[gone].outcome, by_file[gone].reason) == (
        "error",
        "missing_file",
    )

    report = shadow.report(env.db, job.id)
    # libyara may call this job done. The shadow run can't: one file has
    # no verdict.
    assert report["status"] == "running"
    with env.db.session() as session:
        session.get(Job, job.internal_id).status = JobStatus.done
        session.commit()
    report = shadow.report(env.db, job.id)
    assert report["status"] == "incomplete"
    assert [row["file"] for row in report["review"]] == [gone]


def test_disagreement_is_logged_and_stored(env, caplog):
    hit = env.sample("hit", b"..MARKER_ABC..")
    miss = env.sample("miss", b"nothing")
    job = env.job(total_files=2, status=JobStatus.done)
    with caplog.at_level(logging.WARNING):
        # libyara claims the opposite of the truth for both files.
        batch = shadow_scan(env, job, [hit, miss], {miss: ["marker"]})
    assert batch.n_disagree == 2
    rows = {row.file: row for row in env.rows(YaraxOutcome)}
    assert rows[hit].disagreement == "verdict"
    assert (rows[hit].libyara, rows[hit].outcome) == ("no_match", "match")
    assert (rows[miss].libyara, rows[miss].outcome) == ("match", "no_match")
    assert rows[miss].libyara_rules == ["marker"]
    assert caplog.text.count("YARA-X disagrees with libyara") == 2
    report = shadow.report(env.db, job.id)
    # Every file has a YARA-X verdict, so coverage is complete. The
    # disagreements are there to be reviewed.
    assert (report["status"], report["disagreements"]) == ("complete", 2)
    assert len(report["review"]) == 2
    pages = [shadow.report(env.db, job.id, 1, n)["review"] for n in (0, 1)]
    assert [row["file"] for page in pages for row in page] == [hit, miss]


@pytest.mark.parametrize(
    "libyara, rules, outcome, expected",
    [
        ("no_match", [], yarax.Outcome("no_match"), None),
        ("match", ["a"], yarax.Outcome("match", rules=("a",)), None),
        ("match", ["a"], yarax.Outcome("no_match"), "verdict"),
        ("no_match", [], yarax.Outcome("match", rules=("a",)), "verdict"),
        ("match", ["a"], yarax.Outcome("match", rules=("a", "b")), "rules"),
        ("error", [], yarax.Outcome("no_match"), "libyara_error"),
        ("filtered", [], yarax.Outcome("no_match"), "libyara_filtered"),
        ("match", ["a"], yarax.Outcome("timeout", "engine"), None),
        ("no_match", [], yarax.Outcome("error", "short_read"), None),
    ],
)
def test_compare(libyara, rules, outcome, expected):
    assert shadow.compare(libyara, rules, outcome) == expected


def test_unresolved_outcomes_keep_the_job_incomplete(env, monkeypatch):
    files = [env.sample(f"f{i}", b"nothing") for i in range(4)]
    job = env.job(total_files=4, status=JobStatus.done)
    outcomes = iter(
        [
            yarax.Outcome("timeout", "engine"),
            yarax.Outcome("incomplete", "match_cap_unverifiable"),
            yarax.Outcome("error", "scan_error:x"),
            yarax.Outcome("no_match"),
        ]
    )
    monkeypatch.setattr(
        yarax.FileScanner, "scan", lambda self, *args: next(outcomes)
    )
    batch = shadow_scan(env, job, files)
    assert batch.state == shadow.COMMITTED
    assert (
        batch.n_timeout,
        batch.n_incomplete,
        batch.n_error,
        batch.n_no_match,
    ) == (1, 1, 1, 1)
    assert [(r.outcome, r.reason) for r in env.rows(YaraxOutcome)] == [
        ("timeout", "engine"),
        ("incomplete", "match_cap_unverifiable"),
        ("error", "scan_error:x"),
    ]
    assert shadow.report(env.db, job.id)["status"] == "incomplete"


def test_short_read_in_the_worker_is_not_a_no_match(env, monkeypatch):
    hit = env.sample("hit", b"..MARKER_ABC..")
    job = env.job(total_files=1, status=JobStatus.done)
    monkeypatch.setattr(yarax, "_read_all", lambda fd: b"")
    batch = shadow_scan(env, job, [hit], {hit: ["marker"]})
    assert (batch.n_error, batch.n_no_match, batch.n_disagree) == (1, 0, 0)
    assert env.rows(YaraxOutcome)[0].reason == "short_read"


def test_filter_exclusion_and_fetch_failure(env, monkeypatch):
    files = [
        env.sample(name, b"MARKER_ABC") for name in ("skip", "boom", "ok")
    ]

    def filter_(name):
        if name.endswith("skip"):
            return None
        if name.endswith("boom"):
            raise RuntimeError("s3 is down")
        return name

    monkeypatch.setattr(env.state.plugins, "filter", filter_)
    job = env.job(total_files=3, status=JobStatus.done)
    verdicts = {files[0]: shadow.LIBYARA_FILTERED, files[2]: ["marker"]}
    batch = shadow_scan(env, job, files, verdicts)
    assert (batch.n_incomplete, batch.n_excluded) == (1, 1)
    assert (batch.n_error, batch.n_match, batch.n_disagree) == (1, 1, 0)
    reasons = {row.file: row.reason for row in env.rows(YaraxOutcome)}
    assert reasons[files[0]] == "excluded_by_filter"
    assert reasons[files[1]] == "fetch_failed:RuntimeError"
    report = shadow.report(env.db, job.id)
    assert (report["status"], report["excluded"]) == ("incomplete", 1)


def test_same_bytes_are_scanned_hashed_and_shown(env, monkeypatch):
    hit = env.sample("hit", b"..MARKER_ABC..")
    reads = []
    real = yarax._read_all

    def counting(fd):
        reads.append(fd)
        return real(fd)

    monkeypatch.setattr(yarax, "_read_all", counting)
    opened = []
    real_open = yarax.os.open

    def counting_open(path, *args):
        opened.append(path)
        return real_open(path, *args)

    monkeypatch.setattr(yarax.os, "open", counting_open)
    job = env.job(total_files=1)
    shadow_scan(env, job, [hit], {hit: ["marker"]})
    assert opened == [hit] and len(reads) == 1
    (row,) = env.rows(YaraxOutcome)
    assert row.size == 14 and row.sha256 and row.context


# Exactly once


def test_redelivered_batch_is_not_scanned_or_committed_again(env, monkeypatch):
    hit = env.sample("hit", b"..MARKER_ABC..")
    job = env.job(total_files=1)
    shadow.hand_over(env.db, "default", job, "it:50", [hit], {})
    # The libyara task was retried: the same batch is handed over again.
    shadow.hand_over(env.db, "default", job, "it:50", [hit], {})
    assert len(env.queued) == 1 and len(env.rows(YaraxBatch)) == 1
    delivery = env.queued[0]
    env.run_queued()
    assert len(env.rows(YaraxOutcome)) == 1

    def no_scan(*args):
        raise AssertionError("scanned a committed batch again")

    monkeypatch.setattr(scanworker, "verify_file", no_scan)
    delivery[1](*delivery[2])
    assert len(env.rows(YaraxOutcome)) == 1
    # A late commit for it is turned away as well.
    stale = shadow.BatchResult(1)
    stale.add(hit, yarax.Outcome("no_match"), "no_match", [])
    assert shadow.commit(env.db, env.rows(YaraxBatch)[0].id, stale) is False
    assert env.rows(YaraxBatch)[0].n_match == 1


def test_commit_must_account_for_every_file(env):
    job = env.job()
    shadow.hand_over(env.db, "default", job, "it:0", ["/a", "/b"], {})
    batch_id = env.rows(YaraxBatch)[0].id
    result = shadow.BatchResult(2)
    result.add("/a", yarax.Outcome("no_match"), "no_match", [])
    with pytest.raises(ValueError):
        shadow.commit(env.db, batch_id, result)
    assert env.rows(YaraxBatch)[0].state == shadow.QUEUED


def test_batch_with_the_wrong_files_is_aborted(env):
    job = env.job(total_files=1, status=JobStatus.done)
    shadow.hand_over(env.db, "default", job, "it:0", ["/a"], {})
    _, func, (batch_id, group, _, verdicts) = env.queued.pop()
    func(batch_id, group, ["/other"], verdicts)
    (batch,) = env.rows(YaraxBatch)
    assert (batch.state, batch.reason) == ("aborted", "manifest_mismatch")
    assert batch.n_incomplete == 1
    assert shadow.report(env.db, job.id)["status"] == "incomplete"


def test_batch_cut_short_keeps_what_it_has(env, monkeypatch):
    files = [env.sample(f"f{i}", b"MARKER_ABC") for i in range(3)]
    cleaned = []
    monkeypatch.setattr(
        env.state.plugins, "cleanup", lambda: cleaned.append(True)
    )

    def filter_(name):
        if name == files[1]:
            raise StepTimeout("batch took too long")
        return name

    monkeypatch.setattr(env.state.plugins, "filter", filter_)
    job = env.job(total_files=3, status=JobStatus.done)
    with pytest.raises(StepTimeout):
        shadow_scan(env, job, files, {name: ["marker"] for name in files})
    (batch,) = env.rows(YaraxBatch)
    assert batch.state == shadow.ABORTED
    assert batch.reason == "batch_cut_short:StepTimeout"
    # The first file keeps its verdict, the other two are incomplete.
    assert (batch.n_match, batch.n_incomplete) == (1, 2)
    assert cleaned == [True]
    assert env.state.slot.read() is None
    report = shadow.report(env.db, job.id)
    assert (report["status"], report["aborted_batches"]) == ("incomplete", 1)


def test_failed_commit_leaves_the_batch_pending(env, monkeypatch):
    hit = env.sample("hit", b"..MARKER_ABC..")
    job = env.job(total_files=1, status=JobStatus.done)

    def database_is_down(*args):
        raise RuntimeError("connection lost")

    monkeypatch.setattr(shadow, "commit", database_is_down)
    with pytest.raises(RuntimeError):
        shadow_scan(env, job, [hit], {hit: ["marker"]})
    (batch,) = env.rows(YaraxBatch)
    assert batch.state == shadow.QUEUED and env.rows(YaraxOutcome) == []
    report = shadow.report(env.db, job.id)
    assert (report["status"], report["pending"]) == ("incomplete", 1)


def test_batch_that_was_never_delivered_keeps_the_job_incomplete(env):
    job = env.job(total_files=2, status=JobStatus.done)
    shadow.hand_over(env.db, "default", job, "it:0", ["/a", "/b"], {})
    env.queued.clear()  # a worker took it and was never heard of again
    report = shadow.report(env.db, job.id)
    assert (report["status"], report["pending"]) == ("incomplete", 2)


# Accounting


def batch_row(files, state=shadow.COMMITTED, **counts):
    return YaraxBatch(
        job_id=1,
        ruleset_id=1,
        attempt=1,
        batch_key="k",
        files=files,
        manifest_sha256="",
        state=state,
        **counts,
    )


def test_coverage_adds_up():
    done = batch_row(50, n_match=2, n_no_match=48)
    assert shadow.coverage(50, False, [done])["status"] == "complete"
    assert shadow.coverage(50, True, [done])["status"] == "running"
    assert shadow.coverage(0, False, [])["status"] == "complete"

    pending = batch_row(50, state=shadow.QUEUED)
    report = shadow.coverage(100, False, [done, pending])
    assert (report["status"], report["pending"]) == ("incomplete", 50)

    # A batch that libyara scanned but that never reached the shadow.
    report = shadow.coverage(100, False, [done])
    assert (report["status"], report["never_handed_over"]) == (
        "incomplete",
        50,
    )

    for bad in ("n_error", "n_timeout", "n_incomplete"):
        short = batch_row(50, n_no_match=49, **{bad: 1})
        report = shadow.coverage(100, False, [done, short])
        assert report["status"] == "incomplete", bad
        total = sum(report[kind] for kind in yarax.OUTCOMES)
        assert total + report["pending"] == report["handed_over"] == 100


# Long-lived worker


def two_batches(env):
    files = [env.sample(f"f{i}", b"MARKER_ABC") for i in range(3)]
    job = env.job(total_files=6)
    for position in (0, 3):
        shadow.hand_over(env.db, "default", job, f"it:{position}", files, {})
        env.run_queued()
    assert [b.n_match for b in env.rows(YaraxBatch)] == [3, 3]
    return env.state.cache.get(env.rows(YaraxRuleset)[0].id, lambda: None)


def test_steady_state_loads_the_signed_artifact_and_never_compiles(
    env, monkeypatch
):
    configure(monkeypatch, artifact_key="k1")
    env.job()  # admitted here, with the real compiler

    def no_compile(*args, **kwargs):
        raise AssertionError("a worker compiled rules")

    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    monkeypatch.setattr(yarax, "compile_rules", no_compile)
    state = scanworker.process_state()
    scanner = two_batches(env)
    assert scanworker.process_state() is state and state.db is env.db
    assert (state.cache.loads, state.compiles) == (1, 0)
    assert scanner.scanners_built == 1


def test_without_a_key_a_process_compiles_the_job_source_once(env):
    scanner = two_batches(env)
    assert (env.state.cache.loads, env.state.compiles) == (1, 1)
    assert scanner.scanners_built == 1


def test_artifact_changed_in_the_database_is_not_loaded(env, monkeypatch):
    configure(monkeypatch, artifact_key="k1")
    hit = env.sample("hit", b"..MARKER_ABC..")
    job = env.job(total_files=1, status=JobStatus.done)
    # Somebody with database access swaps in rules that match nothing,
    # and fixes up the digest stored next to them.
    other = yarax.compile_rules(
        'rule x { strings: $a = "zzzzzz" condition: $a }'
    )
    with env.db.session() as session:
        ruleset = session.exec(select(YaraxRuleset)).one()
        ruleset.compiled = other.blob
        ruleset.compiled_sha256 = other.sha256
        session.commit()
    batch = shadow_scan(env, job, [hit], {hit: ["marker"]})
    # The worker went back to the job's own source.
    assert (batch.state, batch.n_match) == (shadow.COMMITTED, 1)
    assert env.state.compiles == 1


def test_artifact_signed_with_another_key_is_not_loaded(env, monkeypatch):
    configure(monkeypatch, artifact_key="k1")
    hit = env.sample("hit", b"..MARKER_ABC..")
    job = env.job(total_files=1, status=JobStatus.done)
    configure(monkeypatch, artifact_key="k2")
    batch = shadow_scan(env, job, [hit], {hit: ["marker"]})
    assert (batch.n_match, env.state.compiles) == (1, 1)


@pytest.mark.parametrize(
    "column, value",
    [("engine_version", "0.0.1"), ("source_sha256", "0" * 64)],
)
def test_ruleset_that_is_not_the_admitted_one_aborts_the_batch(
    env, column, value
):
    job = env.job(total_files=1, status=JobStatus.done)
    with env.db.session() as session:
        ruleset = session.exec(select(YaraxRuleset)).one()
        setattr(ruleset, column, value)
        session.commit()
    batch = shadow_scan(env, job, ["/x"])
    assert batch.state == shadow.ABORTED
    assert batch.reason == "ruleset_unavailable:ArtifactError"
    assert batch.n_incomplete == 1


def test_process_leaves_after_an_engine_panic(env, monkeypatch):
    files = [env.sample(f"f{i}", b"nothing") for i in range(2)]
    job = env.job(total_files=2, status=JobStatus.done)
    outcomes = iter(
        [yarax.Outcome("error", "engine_panic"), yarax.Outcome("no_match")]
    )
    monkeypatch.setattr(
        yarax.FileScanner, "scan", lambda self, *args: next(outcomes)
    )
    signals = []
    monkeypatch.setattr(
        scanworker.os, "kill", lambda pid, sig: signals.append((pid, sig))
    )
    batch = shadow_scan(env, job, files)
    # The batch is finished and committed first, then the process goes.
    assert (batch.state, batch.n_error, batch.n_no_match) == (
        "committed",
        1,
        1,
    )
    assert signals == [(scanworker.os.getpid(), scanworker.signal.SIGTERM)]


# Supervisor


def test_slot_shows_the_batch_and_file_in_flight():
    slot = scanworker.Slot()
    assert slot.read() is None
    slot.batch_begin(7)
    between = slot.read()
    assert (between.batch_id, between.name) == (7, None)
    slot.begin("/samples/ü", 12.5)
    slot.stage("scan")
    flight = slot.read()
    assert (flight.batch_id, flight.name, flight.deadline, flight.stage) == (
        7,
        "/samples/ü",
        12.5,
        "scan",
    )
    slot.end()
    assert slot.read().name is None
    slot.begin("x" * 10000, 1.0)
    assert len(slot.read().name) == scanworker.NAME_BYTES
    # A writer that died in the middle of an update: the batch is still
    # known, the file is not.
    slot._seq.value += 1
    dead = slot.read()
    assert (dead.batch_id, dead.name) == (7, None)
    slot._seq.value += 1
    slot.batch_end()
    assert slot.read() is None


class FakeProcess:
    def __init__(self, alive=True, dies=True):
        self.alive = alive
        self.dies = dies
        self.killed = False
        self.exitcode = 1
        self.waited = []

    def is_alive(self):
        return self.alive

    def kill(self):
        self.killed = True
        self.alive = not self.dies

    def join(self, timeout=None):
        self.waited.append(timeout)


def supervised(env, monkeypatch):
    supervisor = scanworker.Supervisor("default", 1, env.db)
    spawned = []
    monkeypatch.setattr(
        supervisor,
        "spawn",
        lambda index: (
            spawned.append(index),
            supervisor.processes.__setitem__(index, FakeProcess()),
        ),
    )
    supervisor.start()
    return supervisor, spawned


def worker_stuck_on(env, supervisor, files, stuck, verdicts=None, now=None):
    """Play a scan process up to the point where it hangs on `stuck`
    (or, with stuck=None, dies after its last finished file)."""
    job = env.job(total_files=len(files), status=JobStatus.done)
    verdicts = verdicts or {}
    shadow.hand_over(env.db, "default", job, "it:0", files, verdicts)
    env.queued.clear()
    batch_id = env.rows(YaraxBatch)[-1].id
    slot = supervisor.slots[0]
    journal = scanworker.Journal(supervisor.journal_path(0))
    slot.batch_begin(batch_id)
    journal.start(batch_id, "default", files, verdicts)
    for name in files:
        if name == stuck:
            slot.begin(name, deadline=100.0)
            slot.stage("scan")
            break
        outcome = yarax.Outcome(
            "match" if name in verdicts else "no_match",
            rules=tuple(verdicts.get(name, ())),
            size=3,
        )
        journal.add(name, outcome, "ab" * 32 if name in verdicts else None)
        if stuck is None and name == files[1]:
            break
    return job, batch_id


def test_journal_reuses_its_file_after_a_committed_batch(
    tmp_path, monkeypatch
):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(1, "default", ["first", "second"], {})
    journal.add("first", yarax.Outcome(yarax.MATCH, rules=("marker",)), "ab")
    journal.add("second", yarax.Outcome(yarax.NO_MATCH), None)
    capacity = path.stat().st_size
    monkeypatch.setattr(
        os, "truncate", lambda *args: pytest.fail("truncated journal")
    )
    journal.finish()
    assert scanworker.Journal.read(str(path)) is None

    journal.start(2, "default", ["third"], {})
    outcome = yarax.Outcome(yarax.NO_MATCH, size=42)
    journal.add("third", outcome, None)
    assert path.stat().st_size == capacity
    assert scanworker.Journal.read(str(path)) == (
        dict(batch_id=2, group_id="default", files=["third"], verdicts={}),
        [("third", outcome, None)],
    )


def test_journal_recovers_published_entries_before_an_interrupted_write(
    tmp_path,
):
    path = tmp_path / "journal"
    journal = scanworker.Journal(str(path))
    journal.start(1, "default", ["first", "second"], {})
    outcome = yarax.Outcome(
        yarax.MATCH,
        rules=("marker",),
        context={
            "marker": {f"$s{i}": {"matching": "YWJj" * 50} for i in range(400)}
        },
        size=42,
    )
    journal.add("first", outcome, "ab")
    end = path.read_bytes().index(b"\0")
    with path.open("r+b") as handle:
        # The payload can reach the file before its leading byte is published.
        handle.seek(end + 1)
        handle.write(b'["second", ["match", ')
    batch, done = scanworker.Journal.read(str(path))
    assert batch["files"] == ["first", "second"]
    assert done == [("first", outcome, "ab")]


def test_watchdog_kills_an_overdue_scan_and_records_a_timeout(
    env, monkeypatch
):
    supervisor, spawned = supervised(env, monkeypatch)
    names = [f"/s/{i}" for i in range(5)]
    job, batch_id = worker_stuck_on(
        env, supervisor, names, stuck=names[2], verdicts={names[1]: ["marker"]}
    )
    stuck = supervisor.processes[0]

    supervisor.check(now=99.0)
    assert not stuck.killed and env.rows(YaraxBatch)[0].state == "queued"

    supervisor.check(now=100.5)
    assert stuck.killed and stuck.waited == [supervisor.KILL_WAIT]
    supervisor.check(now=100.6)
    assert spawned == [0, 0] and supervisor.processes[0] is not stuck
    assert supervisor.slots[0].read() is None

    first, rest = env.rows(YaraxBatch)
    # The two files scanned before the stuck one keep their verdicts,
    # the stuck one is a timeout, and nothing else is charged to it.
    assert (first.state, first.reason, first.files) == (
        "aborted",
        "watchdog:scan",
        3,
    )
    assert (first.n_match, first.n_no_match, first.n_timeout) == (1, 1, 1)
    assert first.n_incomplete == 0
    rows = {row.file: row for row in env.rows(YaraxOutcome)}
    assert (rows[names[2]].outcome, rows[names[2]].reason) == (
        "timeout",
        "watchdog:scan",
    )
    assert (rows[names[1]].outcome, rows[names[1]].libyara) == (
        "match",
        "match",
    )
    # The two files it never got to are queued again, as their own batch.
    assert (rest.state, rest.files, rest.batch_key) == ("queued", 2, "it:0+3")
    (delivery,) = env.queued
    assert delivery[2][2] == names[3:]
    report = shadow.report(env.db, job.id)
    assert (report["handed_over"], report["pending"]) == (5, 2)

    # The killed process's late commit, had it got that far, is refused.
    late = shadow.BatchResult(5)
    for name in names:
        late.add(name, yarax.Outcome("no_match"), "no_match", [])
    assert shadow.commit(env.db, batch_id, late) is False

    # The replacement finishes the rest; only the stuck file is missing.
    for name in names[3:]:
        env.sample(name.rsplit("/", 1)[1], b"nothing")
    monkeypatch.setattr(env.state.plugins, "filter", lambda name: None)
    env.run_queued()
    report = shadow.report(env.db, job.id)
    assert report["pending"] == 0 and report["status"] == "incomplete"


def test_process_that_dies_between_files_loses_nothing(env, monkeypatch):
    supervisor, spawned = supervised(env, monkeypatch)
    names = [f"/s/{i}" for i in range(4)]
    job, batch_id = worker_stuck_on(env, supervisor, names, stuck=None)
    supervisor.processes[0].alive = False
    supervisor.check(now=5.0)
    first, rest = env.rows(YaraxBatch)
    # Two files were done: that part is a complete, committed batch.
    assert (first.state, first.files, first.n_no_match) == ("committed", 2, 2)
    assert (rest.state, rest.files) == ("queued", 2)
    assert env.rows(YaraxOutcome) == []


def test_process_that_dies_before_its_first_file_is_not_requeued_forever(
    env, monkeypatch
):
    supervisor, spawned = supervised(env, monkeypatch)
    names = ["/s/0", "/s/1"]
    job = env.job(total_files=2, status=JobStatus.done)
    shadow.hand_over(env.db, "default", job, "it:0", names, {})
    env.queued.clear()
    batch_id = env.rows(YaraxBatch)[0].id
    supervisor.slots[0].batch_begin(batch_id)
    scanworker.Journal(supervisor.journal_path(0)).start(
        batch_id, "default", names, {}
    )
    supervisor.processes[0].alive = False
    supervisor.check(now=5.0)
    (batch,) = env.rows(YaraxBatch)
    assert (batch.state, batch.reason) == ("aborted", "worker_exit")
    assert batch.n_incomplete == 2 and env.queued == []


def test_worker_that_dies_on_a_file_is_an_error(env, monkeypatch):
    supervisor, spawned = supervised(env, monkeypatch)
    names = ["/s/0", "/s/1"]
    job, batch_id = worker_stuck_on(env, supervisor, names, stuck=names[0])
    supervisor.processes[0].alive = False
    supervisor.check(now=5.0)
    (row,) = env.rows(YaraxOutcome)
    assert (row.file, row.outcome, row.reason) == (
        names[0],
        "error",
        "worker_exit",
    )
    first, rest = env.rows(YaraxBatch)
    assert (first.state, first.files, rest.files) == ("aborted", 1, 1)


def test_lost_file_without_a_journal_still_gets_its_outcome(env, monkeypatch):
    supervisor, spawned = supervised(env, monkeypatch)
    job = env.job(total_files=3, status=JobStatus.done)
    shadow.hand_over(env.db, "default", job, "it:0", ["/a", "/b", "/c"], {})
    env.queued.clear()
    supervisor.slots[0].batch_begin(env.rows(YaraxBatch)[0].id)
    supervisor.slots[0].begin("/b", deadline=100.0)
    supervisor.check(now=101.0)
    (batch,) = env.rows(YaraxBatch)
    assert (batch.state, batch.n_timeout, batch.n_incomplete) == (
        "aborted",
        1,
        2,
    )
    assert env.queued == []


def test_crash_looping_worker_is_restarted_more_and_more_slowly(
    env, monkeypatch
):
    supervisor, spawned = supervised(env, monkeypatch)
    now = 0.0
    gaps = []
    for _ in range(6):
        supervisor.processes[0].alive = False
        supervisor.check(now=now)
        assert supervisor.processes[0] is None
        gaps.append(supervisor.respawn_at[0] - now)
        now = supervisor.respawn_at[0]
        supervisor.check(now=now - 0.01)
        assert supervisor.processes[0] is None
        supervisor.check(now=now)
        assert supervisor.processes[0] is not None
    assert gaps == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0]
    # One that ran for a while before dying starts from scratch again,
    # and so does one that left on purpose.
    supervisor.processes[0].alive = False
    supervisor.check(now=now + 100)
    assert supervisor.respawn_at[0] == now + 100
    supervisor.check(now=now + 100)
    supervisor.processes[0].alive = False
    supervisor.processes[0].exitcode = 0
    supervisor.check(now=now + 101)
    assert supervisor.respawn_at[0] == now + 101


def test_process_that_will_not_die_does_not_block_the_supervisor(
    env, monkeypatch
):
    supervisor, spawned = supervised(env, monkeypatch)
    names = ["/s/0", "/s/1"]
    job, batch_id = worker_stuck_on(env, supervisor, names, stuck=names[0])
    zombie = supervisor.processes[0]
    zombie.dies = False
    old_slot = supervisor.slots[0]
    supervisor.check(now=101.0)
    assert zombie.killed and zombie.waited == [supervisor.KILL_WAIT]
    assert supervisor.unkillable == [zombie]
    # It is written off: outcome recorded, and its replacement gets a
    # slot the zombie can't scribble on.
    assert env.rows(YaraxOutcome)[0].reason == "watchdog:scan"
    assert supervisor.slots[0] is not old_slot
    supervisor.check(now=101.1)
    assert supervisor.processes[0] is not zombie


def test_hard_timeout_must_be_above_the_engine_timeout(monkeypatch):
    configure(monkeypatch, scan_timeout=60, hard_timeout=60)
    try:
        with pytest.raises(SystemExit, match="hard_timeout"):
            scanworker.supervise("default", 1)
    finally:
        app_config.yarax.clear_cache()


def hang(group_id, index, slot, journal_path):
    slot.batch_begin(1)
    slot.begin("/s/stuck", time.monotonic() + 0.2)
    slot.stage("scan")
    time.sleep(60)


def test_watchdog_kills_a_real_process(env, monkeypatch):
    job = env.job(total_files=1, status=JobStatus.done)
    shadow.hand_over(env.db, "default", job, "it:0", ["/s/stuck"], {})
    monkeypatch.setattr(scanworker, "run_worker", hang)
    supervisor = scanworker.Supervisor("default", 1, env.db)
    supervisor.start()
    try:
        first = supervisor.processes[0]
        deadline = time.monotonic() + 10
        while supervisor.restarts == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
            supervisor.check()
        assert supervisor.restarts == 1
        assert not first.is_alive() and first.exitcode == -9
        supervisor.check()
        assert supervisor.processes[0].is_alive()
    finally:
        supervisor.stop()
    (row,) = env.rows(YaraxOutcome)
    assert (row.outcome, row.reason) == ("timeout", "watchdog:scan")
