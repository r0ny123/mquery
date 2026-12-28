"""Admission: YARA-X compiles every submitted rule once, in a bounded
child, and a rule it rejects or can't answer for is not run."""

import importlib
import json
import os
import threading
import time
import types
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlmodel import SQLModel, select

from .. import admission, app
from ..config import app_config
from ..db import Database
from ..lib import indexbackend, yarax
from ..models.job import Job
from ..models.yarax import YaraxJob, YaraxRuleset
from ..schema import QueryRequestSchema
from .conftest import reset_database

if os.environ.get("MQUERY_REQUIRE_YX2URSA"):
    # In the test image the wheel is built in: missing means broken.
    importlib.import_module("yx2ursa")
else:
    pytest.importorskip("yx2ursa")

RULE = 'rule marker { strings: $a = "MARKER_ABC" condition: $a }'
# Classic YARA takes this. YARA-X does not: a single-byte pattern is slow.
SLOW_PATTERN = (
    'rule r { strings: $a = "MARKER_ABC" $b = { 00 } condition: $a and $b }'
)
# Takes YARA-X several seconds.
SLOW_TO_COMPILE = (
    "rule many { strings: %s condition: any of them }"
    % " ".join(
        f'$s{n} = "{n * 2654435761 % 2**32:08x}{n:08x}" ascii wide xor'
        for n in range(20_000)
    )
)


def configure(monkeypatch, **values):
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
    monkeypatch.setattr(admission, "_unavailable_until", {})
    configure(monkeypatch, compile_retry_after=0)
    samples = tmp_path / "samples"
    samples.mkdir()

    def sample(name, content):
        path = samples / name
        path.write_bytes(content)
        return str(path)

    def rows(model):
        with db.session() as session:
            return session.exec(select(model)).all()

    yield SimpleNamespace(db=db, sample=sample, rows=rows)
    app_config.yarax.clear_cache()
    db.engine.dispose()


def submit(env, monkeypatch, raw_yara, method="query", **kwargs):
    monkeypatch.setattr(app, "db", env.db)
    # One pinned dataset, so the search waits for a worker.
    monkeypatch.setattr(
        indexbackend,
        "scope",
        lambda row: indexbackend.PinnedScope(["ursadb:tail"], None, 1),
    )
    env.db.register_active_agent("default", {}, [])
    request = QueryRequestSchema(raw_yara=raw_yara, method=method, **kwargs)
    return app.query(request, app.User(None))


def refused(env, monkeypatch, raw_yara, **kwargs):
    with pytest.raises(HTTPException) as caught:
        submit(env, monkeypatch, raw_yara, **kwargs)
    assert env.rows(Job) == []
    return caught.value


def test_rule_is_compiled_once_at_submission(env, monkeypatch):
    first = admission.admit(env.db, RULE)
    (ruleset,) = env.rows(YaraxRuleset)
    assert (first.ruleset_id, first.error) == (ruleset.id, None)
    assert ruleset.status == "compiled"
    assert ruleset.engine_version == yarax.engine_version()

    def no_compile(*args, **kwargs):
        raise AssertionError("compiled a second time")

    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    assert admission.admit(env.db, RULE).ruleset_id == first.ruleset_id
    assert len(env.rows(YaraxRuleset)) == 1


def test_rejected_rule_is_refused_with_the_reason(env, monkeypatch):
    bad = 'include "x.yar"\n' + RULE
    first = admission.admit(env.db, bad)
    assert "include statements not allowed" in first.error
    (ruleset,) = env.rows(YaraxRuleset)
    assert ruleset.status == "rejected"
    assert admission.admit(env.db, bad) == first
    error = refused(env, monkeypatch, SLOW_PATTERN)
    assert error.status_code == 400
    assert "YARA-X rejected the rule" in error.detail
    assert "slow pattern" in error.detail
    stored = [ruleset.status for ruleset in env.rows(YaraxRuleset)]
    assert stored == ["rejected"] * 2


def test_rule_that_takes_too_long_to_compile_is_not_remembered(
    env, monkeypatch
):
    configure(monkeypatch, compile_timeout=1)
    started = time.monotonic()
    admitted = admission.admit(env.db, SLOW_TO_COMPILE)
    assert time.monotonic() - started < 4
    assert admitted.error is None and admitted.unavailable is None
    assert "did not compile within 1 seconds" in admitted.too_slow
    assert env.rows(YaraxRuleset) == []
    # Asking again would end the same: the client is told so, not to
    # retry.
    error = refused(env, monkeypatch, SLOW_TO_COMPILE)
    assert error.status_code == 422 and not error.headers
    assert "compile_timeout" in error.detail


def test_compiler_that_crashes_is_not_a_verdict_on_the_rule(env, monkeypatch):
    configure(monkeypatch, compile_memory=1)
    admitted = admission.admit(env.db, RULE)
    assert admitted.error is None and admitted.ruleset_id is None
    assert "compiler failed (exit -6)" in admitted.unavailable
    assert env.rows(YaraxRuleset) == []
    # Once the compiler works again, the same rule gets compiled.
    configure(monkeypatch, compile_memory=2 << 30)
    assert admission.admit(env.db, RULE).ruleset_id is not None
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_damaged_reply_is_not_a_verdict_either(env, monkeypatch):
    real_run = yarax._run_child

    def truncated(request, timeout):
        output, code = real_run(request, timeout)
        # The artifact is cut short.
        return output[: output.index(b"\n") + 10], code

    monkeypatch.setattr(yarax, "_run_child", truncated)
    assert "damaged" in admission.admit(env.db, RULE).unavailable
    assert env.rows(YaraxRuleset) == []


@pytest.mark.parametrize(
    "failure",
    [yarax.CompileUnavailable("stuck"), ValueError("bug")],
)
def test_no_answer_from_yarax_is_a_retryable_refusal(
    env, monkeypatch, failure
):
    def nothing(*args, **kwargs):
        raise failure

    monkeypatch.setattr(yarax, "compile_isolated", nothing)
    error = refused(env, monkeypatch, RULE)
    assert error.status_code == 503
    assert error.headers == {"Retry-After": "30"}
    assert env.rows(YaraxRuleset) == []


def test_rule_the_compiler_gave_no_answer_for_is_tried_again(env, monkeypatch):
    """The client is told to try again in 30 s, so nothing keeps the
    rule out for longer."""
    configure(monkeypatch, compile_retry_after=600)
    calls = []

    def stuck(*args, **kwargs):
        calls.append(1)
        raise yarax.CompileUnavailable("stuck")

    monkeypatch.setattr(yarax, "compile_isolated", stuck)
    assert admission.admit(env.db, RULE).unavailable == "stuck"
    assert admission.admit(env.db, RULE).unavailable == "stuck"
    assert len(calls) == 2


def test_compiler_that_cannot_be_started_is_unavailable(env, monkeypatch):
    def no_fork(*args, **kwargs):
        raise BlockingIOError("cannot fork")

    monkeypatch.setattr(yarax, "_forker", None)
    monkeypatch.setattr(yarax.subprocess, "Popen", no_fork)
    assert "could not start" in admission.admit(env.db, RULE).unavailable


def test_no_verdict_is_kept_of_an_engine_installed_meanwhile(env, monkeypatch):
    """The compile child runs the new one, and the key names the old."""
    monkeypatch.setattr(yarax, "_LOADED", (0,))
    assert "restart" in admission.admit(env.db, RULE).unavailable
    assert env.rows(YaraxRuleset) == []


def test_a_submission_waits_for_a_compile_to_end(env, monkeypatch):
    configure(monkeypatch, compile_concurrency=1)
    slots = admission.compile_slots()
    assert slots.acquire(blocking=False)
    threading.Timer(0.2, slots.release).start()
    assert admission.admit(env.db, RULE).ruleset_id is not None


def test_compiles_in_flight_are_bounded(env, monkeypatch):
    monkeypatch.setattr(admission, "SLOT_WAIT", 0)
    configure(monkeypatch, compile_concurrency=1)
    slots = admission.compile_slots()
    assert slots.acquire(blocking=False)
    try:

        def no_child(*args, **kwargs):
            raise AssertionError("compiled past the limit")

        monkeypatch.setattr(yarax, "compile_isolated", no_child)
        admitted = admission.admit(env.db, RULE)
        assert admitted.ruleset_id is None and admitted.error is None
        assert admitted.unavailable == admission.BUSY
        assert env.rows(YaraxRuleset) == []
    finally:
        slots.release()
    monkeypatch.undo()
    monkeypatch.setattr(admission, "SLOT_WAIT", 0)
    configure(monkeypatch, compile_concurrency=1, compile_retry_after=0)
    assert admission.admit(env.db, RULE).ruleset_id is not None
    # The slot is given back after a compile, even a failing one.
    assert admission.compile_slots().acquire(blocking=False)
    try:
        # A known rule whose translation needs a child waits its turn too.
        monkeypatch.setattr(admission, "_unavailable_until", {})
        monkeypatch.setattr(yarax, "translate_isolated", no_child)
        with env.db.session() as session:
            for row in session.exec(select(YaraxJob)).all():
                session.delete(row)
            session.commit()
        assert admission.admit(env.db, RULE).unavailable == admission.BUSY
    finally:
        admission.compile_slots().release()


def test_legacy_admission_uses_cached_translation_when_compiles_are_busy(
    env, monkeypatch
):
    submit(env, monkeypatch, RULE)
    with env.db.session() as session:
        for ruleset in session.exec(select(YaraxRuleset)).all():
            ruleset.engine_build_hash = None
        session.commit()
    busy = SimpleNamespace(acquire=lambda **_: False)
    monkeypatch.setattr(admission, "compile_slots", lambda: busy)
    result = admission.admit(env.db, RULE)
    assert result.unavailable is None
    ((ruleset,), (link,)) = env.rows(YaraxRuleset), env.rows(YaraxJob)
    assert result.ruleset_id == ruleset.id == link.ruleset_id
    assert ruleset.engine_build_hash is None
    assert result.translation.result == link.translation


def test_compile_child_has_a_cpu_limit(monkeypatch):
    seen = {}
    real_run = yarax._run_child

    def spy(request, timeout):
        seen.update(request)
        return real_run(request, timeout)

    monkeypatch.setattr(yarax, "_run_child", spy)
    yarax.compile_isolated(RULE, timeout=7.5)
    assert seen["cpu"] == 9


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
    first = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    (ruleset,) = env.rows(YaraxRuleset)

    # The operator changes how rules are compiled. A new submission of
    # the same source gets a new ruleset, the old job keeps its own.
    configure(monkeypatch, legacy_regex="true")
    second = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    links = {link.job_id: link.ruleset_id for link in env.rows(YaraxJob)}
    assert links[first.internal_id] == ruleset.id
    assert links[second.internal_id] not in (None, ruleset.id)
    assert len(env.rows(YaraxRuleset)) == 2


def test_submissions_of_a_new_rule_at_one_moment_share_its_ruleset(
    env, monkeypatch
):
    both = [admission.admit(env.db, RULE, store=False) for _ in range(2)]
    assert all(admitted.new for admitted in both)
    assert env.rows(YaraxRuleset) == []
    for admitted in both:
        monkeypatch.setattr(
            admission, "admit_quietly", lambda *_, admitted=admitted: admitted
        )
        submit(env, monkeypatch, RULE)
    (ruleset,) = env.rows(YaraxRuleset)
    links = env.rows(YaraxJob)
    assert [link.ruleset_id for link in links] == [ruleset.id] * 2
    assert links[0].plan_hash == links[1].plan_hash is not None


def test_submission_records_plan_and_separates_engine_builds(env, monkeypatch):
    first = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    monkeypatch.setattr(yarax, "engine_build_hash", lambda: "other-build")
    second = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    links = {row.job_id: row for row in env.rows(YaraxJob)}
    old, new = links[first.internal_id], links[second.internal_id]
    assert old.plan_hash and new.plan_hash
    assert old.engine_build_hash != new.engine_build_hash == "other-build"
    assert old.ruleset_id != new.ruleset_id
    assert {row.engine_version for row in env.rows(YaraxRuleset)} == {
        yarax.engine_version()
    }


def test_syntax_only_yarax_reads_is_just_accepted(env, monkeypatch):
    xor = RULE.replace(" condition", " xor fullword condition")
    job = env.db.get_job(submit(env, monkeypatch, xor).query_hash)
    assert job.raw_yara == xor


def test_rule_without_a_plan_needs_a_slow_query(env, monkeypatch):
    every = "rule every { condition: true }\n" + RULE
    error = refused(env, monkeypatch, every)
    assert error.status_code == 400
    assert "Slow rules: every." in error.detail
    assert "Rule every: it has no text, hex or regex" in error.detail
    assert "not allowed by this server" in error.detail
    env.db.set_config_key("Mquery", "query_allow_slow", "true")
    error = refused(env, monkeypatch, every)
    assert "You can force a slow query" in error.detail
    # It was compiled for the refused search.
    monkeypatch.setattr(yarax, "compile_isolated", None)
    response = submit(env, monkeypatch, every, force_slow_queries=True)
    assert env.db.get_job(response.query_hash).ursadb_query == "{}"


def test_rule_with_only_size_bounds_needs_a_slow_query(env, monkeypatch):
    # A size bound narrows nothing by content: nearly every file is read.
    sized = "rule sized { condition: filesize > 0 }\n" + RULE
    error = refused(env, monkeypatch, sized)
    assert "Slow rules: sized." in error.detail
    error = refused(env, monkeypatch, "rule sized { condition: filesize > 0 }")
    assert "Slow rules: sized." in error.detail
    # Bounds next to a literal, or a size-only private rule, are fine.
    gated = (
        "private rule p { condition: filesize > 0 }\n"
        'rule r { strings: $a = "MARKER_ABC" condition: $a and p }'
    )
    assert submit(env, monkeypatch, gated).query_hash


def test_unused_import_is_a_warning_not_a_refusal(env, monkeypatch):
    source = 'import "pe"\nimport "elf"\n' + RULE.replace(
        "condition: $a", "condition: $a and pe.is_pe"
    )
    response = submit(env, monkeypatch, source)
    assert response.query_hash
    assert len(response.warnings) == 1 and '"elf"' in response.warnings[0]
    assert submit(env, monkeypatch, RULE).warnings == []


@pytest.mark.parametrize(
    "source",
    [
        'import "math"\nrule a { condition: math /* c */ . entropy(0, 1) > 1 }',
        '/* import "elf" */\nrule a { condition: true }',
        'rule a { condition: true }\nimport "elf"',
        'import "pe"\nrule a { strings: $a = "pe.x" condition: $a }',
    ],
)
def test_import_lint_stays_silent_when_in_doubt(source):
    assert admission.unused_imports(source) == []


def test_import_lint_is_linear_on_unclosed_comments():
    source = 'import "pe"\nrule a { condition: true }' + "/*a" * 200_000
    assert len(admission.unused_imports(source)) == 1


def test_parse_shows_the_translators_plan_and_starts_nothing(env, monkeypatch):
    source = (
        "private rule p { condition: filesize > 0 }\n"
        "global rule g { condition: true }\n" + RULE
    )
    rows = submit(env, monkeypatch, source, method="parse")
    assert [
        (row.rule_name, row.is_private, row.is_global, row.is_degenerate)
        for row in rows
    ] == [
        ("p", True, False, False),
        ("g", False, True, True),
        ("marker", False, False, False),
    ]
    assert rows[0].parsed == "filesize > 0"
    assert rows[2].parsed == "{4d41524b45525f414243}"
    assert env.rows(Job) == []
    assert len(env.rows(YaraxRuleset)) == 1


def test_source_without_a_rule_is_refused(env, monkeypatch):
    error = refused(env, monkeypatch, "// nothing here\n")
    assert (error.status_code, error.detail) == (400, "No rule was specified.")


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
    configure(monkeypatch, file_records=text, legacy_regex=text)
    try:
        assert app_config.yarax.file_records is expected
        assert app_config.yarax.legacy_regex is expected
    finally:
        app_config.yarax.clear_cache()


def test_boolean_setting_with_a_typo_is_refused(monkeypatch):
    configure(monkeypatch, file_records="flase")
    try:
        with pytest.raises(ValueError):
            _ = app_config.yarax.file_records
        # The startup check in config.py reads everything at once.
        with pytest.raises(ValueError):
            app_config.yarax.read()
    finally:
        app_config.yarax.clear_cache()


def test_rules_compiled_before_imports_were_kept_get_them_back(
    env, monkeypatch
):
    source = 'import "time"\n' + RULE
    first = admission.admit(env.db, source)
    with env.db.session() as session:
        ruleset = session.get(YaraxRuleset, first.ruleset_id)
        ruleset.imports = None
        session.add(ruleset)
        session.commit()
    assert admission.admit(env.db, source).ruleset_id == first.ruleset_id
    (ruleset,) = env.rows(YaraxRuleset)
    assert ruleset.imports == ["time"]

    def no_compile(*args, **kwargs):
        raise AssertionError("compiled a third time")

    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    admission.admit(env.db, source)
