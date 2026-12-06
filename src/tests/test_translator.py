"""The yx2ursa translator in the submission path: what each mode stores
and sends, and that nothing the translator does can fail a submission
or narrow a search."""

import importlib
import json
import logging
import os
import time
from types import SimpleNamespace

import pytest

from .. import shadow, tasks, translator
from ..config import app_config
from ..lib import yarax
from ..lib.ursadb import UrsaDb
from ..lib.yaraparse import prefilter_yara
from ..models.job import JobStatus
from ..models.jobdataset import JobDelivery
from ..models.yarax import YaraxJob, YaraxRuleset
from ..plugins import PluginManager
from . import test_shadow as base
from .test_shadow import ONLY_LIBYARA, RULE, configure, submit

if os.environ.get("MQUERY_REQUIRE_YX2URSA"):
    # In the test image the wheel is built in: missing means broken.
    importlib.import_module("yx2ursa")
else:
    pytest.importorskip("yx2ursa")

env = base.env

MARKER = "{4d41524b45525f414243}"
SIZED = (
    'rule r { strings: $a = "MARKER_ABC" condition: $a and filesize < 1MB }'
)
# What the old parser sends for either rule. Not the same text as the
# translator's, so the tests can tell which one went out.
OLD = prefilter_yara(SIZED).query
assert OLD == prefilter_yara(RULE).query and OLD != MARKER
TWO_RULES = """
rule first { strings: $a = "MARKER_ABC" condition: $a }
rule second { strings: $b = "OTHER_DEF" condition: $b }
"""


@pytest.fixture(autouse=True)
def fresh_warnings(monkeypatch):
    monkeypatch.setattr(translator, "_warned", set())


def link(env):
    return env.rows_of(YaraxJob)[-1]


def fake_translator(tmp_path, monkeypatch, body, version=None):
    """Put a stand-in yx2ursa module in front of the real one, for the
    compile child only."""
    version = version or yarax.engine_version()
    (tmp_path / "fake").mkdir(exist_ok=True)
    (tmp_path / "fake" / "yx2ursa.py").write_text(
        f"PARSER_VERSION = {version!r}\n"
        f"BUILD_ID = {yarax.translator_build()!r}\n"
        "def translate(source, relaxed_re=False, limits=None, *, "
        f"filesize=True):\n    {body}\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "fake"))


def count_children(monkeypatch):
    """Collect the request of every child process that gets started."""
    calls = []
    real_run = yarax.subprocess.run

    def spy(command, **kwargs):
        calls.append(json.loads(kwargs["input"]))
        return real_run(command, **kwargs)

    monkeypatch.setattr(yarax.subprocess, "run", spy)
    return calls


def sent_to_ursadb(env, monkeypatch, job_id):
    """The query stored with the search, which is what its selects send."""
    return env.db.get_job(job_id).ursadb_query


# The translator itself


def test_translation_has_a_query_per_rule_and_says_where_it_comes_from():
    result = yarax.translate_rules(TWO_RULES)
    assert result["combined"] == f"({MARKER} | {{4f544845525f444546}})"
    first, second = result["rules"]
    assert (first["rule"], first["query"]) == ("first", MARKER)
    assert second["rule"] == "second"
    assert first["patterns"] == [
        {
            "id": "$a",
            "src": '$a = "MARKER_ABC"',
            "query": MARKER,
            "all": False,
        }
    ]


def test_filesize_is_only_used_when_asked_for():
    assert "filesize" not in yarax.translate_rules(SIZED)["combined"]
    sized = yarax.translate_rules(SIZED, yarax.TranslateRequest(filesize=True))
    assert sized["combined"] == f"({MARKER} & filesize < 1048576)"


def test_translator_built_for_another_engine_is_not_trusted(monkeypatch):
    real = importlib.import_module("yx2ursa")
    assert real.PARSER_VERSION == yarax.engine_version()
    monkeypatch.setattr(yarax, "engine_version", lambda: "1.26.0")
    with pytest.raises(yarax.TranslationUnavailable) as refused:
        yarax.translate_rules(RULE)
    assert "1.25.0 parser" in str(refused.value)
    assert "scanner is YARA-X 1.26.0" in str(refused.value)


def test_translator_without_a_version_is_not_trusted():
    old_build = SimpleNamespace(translate=lambda *a, **kw: {"combined": "x"})
    with pytest.raises(yarax.TranslationUnavailable):
        yarax.translate_rules(RULE, module=old_build)


class PanicException(BaseException):
    """What pyo3 raises for a Rust panic that nothing caught."""


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("YARA query translator panicked"),
        TypeError("argument 'source': 'bytes' is not 'str'"),
        UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed"),
        ValueError("unknown limit"),
        OverflowError("can't convert negative int to unsigned"),
        MemoryError(),
        PanicException(),
    ],
)
def test_whatever_the_binding_raises_is_just_no_translation(error):
    def failing(*args, **kwargs):
        raise error

    module = SimpleNamespace(
        PARSER_VERSION=yarax.engine_version(), translate=failing
    )
    with pytest.raises(yarax.TranslationUnavailable):
        yarax.translate_rules(RULE, module=module)


def test_other_base_exceptions_are_not_swallowed():
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    module = SimpleNamespace(
        PARSER_VERSION=yarax.engine_version(), translate=interrupted
    )
    with pytest.raises(KeyboardInterrupt):
        yarax.translate_rules(RULE, module=module)


def test_source_the_binding_cannot_take_is_no_translation():
    # Lone surrogates, as in a rule file read with surrogateescape.
    with pytest.raises(yarax.TranslationUnavailable) as refused:
        yarax.translate_rules(
            'rule r { strings: $a = "ab\udcffcd" condition: $a }'
        )
    assert "UnicodeEncodeError" in str(refused.value)


def test_answer_of_another_shape_is_no_translation():
    module = SimpleNamespace(
        PARSER_VERSION=yarax.engine_version(),
        translate=lambda *a, **kw: {"combined": None, "rules": []},
    )
    with pytest.raises(yarax.TranslationUnavailable):
        yarax.translate_rules(RULE, module=module)
    module.translate = lambda *a, **kw: {"rules": []}
    with pytest.raises(yarax.TranslationUnavailable):
        yarax.translate_rules(RULE, module=module)


def test_missing_package_is_no_translation(monkeypatch):
    def missing(name):
        raise ImportError(f"No module named {name!r}")

    monkeypatch.setattr(yarax.importlib, "import_module", missing)
    with pytest.raises(yarax.TranslationUnavailable) as refused:
        yarax.translate_rules(RULE)
    assert "not installed" in str(refused.value)


def test_long_combined_query_is_dropped_whole_never_shortened():
    full = yarax.translate_rules(TWO_RULES)
    size = len(full["combined"])
    assert (
        yarax.translate_rules(
            TWO_RULES, yarax.TranslateRequest(max_query=size)
        )
        == full
    )
    short = yarax.translate_rules(
        TWO_RULES, yarax.TranslateRequest(max_query=size - 1)
    )
    assert short["combined"] is None
    assert "over the limit" in short["combined_dropped"]
    # The per-rule queries are still there to read.
    assert [rule["query"] for rule in short["rules"]] == [
        rule["query"] for rule in full["rules"]
    ]


def test_stored_explanation_is_bounded():
    many = "\n".join(
        f'rule r{i} {{ strings: $a = "MARKER_{i:05}" condition: $a }}'
        for i in range(400)
    )
    kept = yarax.translate_rules(many, yarax.TranslateRequest(max_query=2000))
    assert kept["combined"] is None
    assert len(kept["rules"]) == 400
    assert "patterns" in kept["rules"][0]
    assert kept["rules"][-1] == {"rule": "r399", "all": False, "omitted": True}
    # Whole entries or none: a query that is listed is the real one.
    for rule in kept["rules"]:
        assert rule.get("omitted") or rule["query"].startswith("{4d41")


# The child process


def test_compile_and_translation_come_from_one_child(monkeypatch):
    calls = count_children(monkeypatch)
    done = yarax.compile_isolated(RULE, translate=yarax.TranslateRequest())
    assert len(calls) == 1 and calls[0]["translate"]["filesize"] is False
    assert done.translation.result["combined"] == MARKER
    assert done.translation.error is None
    assert yarax.load_rules(done.blob, done.sha256, yarax.engine_version())
    # Nobody asked: no translation, and the old reply format.
    assert yarax.compile_isolated(RULE).translation is None


def test_rejected_rule_is_not_translated():
    with pytest.raises(yarax.RuleRejected):
        yarax.compile_isolated(
            ONLY_LIBYARA, translate=yarax.TranslateRequest()
        )


def test_translation_alone_runs_in_the_child_too(monkeypatch):
    calls = count_children(monkeypatch)
    translation = yarax.translate_isolated(RULE, yarax.TranslateRequest())
    assert len(calls) == 1
    assert translation.result["combined"] == MARKER


def test_translator_that_kills_the_child_leaves_the_compile_standing(
    tmp_path, monkeypatch
):
    fake_translator(tmp_path, monkeypatch, "import os; os.abort()")
    done = yarax.compile_isolated(RULE, translate=yarax.TranslateRequest())
    assert yarax.load_rules(done.blob, done.sha256, yarax.engine_version())
    assert done.translation.result is None
    assert "crashed" in done.translation.error
    alone = yarax.translate_isolated(RULE, yarax.TranslateRequest())
    assert alone.result is None and "crashed" in alone.error


def test_translator_that_never_returns_leaves_the_compile_standing(
    tmp_path, monkeypatch
):
    fake_translator(tmp_path, monkeypatch, "import time; time.sleep(60)")
    started = time.monotonic()
    done = yarax.compile_isolated(
        RULE, timeout=3, translate=yarax.TranslateRequest()
    )
    assert time.monotonic() - started < 15
    assert yarax.load_rules(done.blob, done.sha256, yarax.engine_version())
    assert done.translation.result is None
    assert "did not translate within 3 seconds" in done.translation.error
    alone = yarax.translate_isolated(RULE, yarax.TranslateRequest(), timeout=1)
    assert alone.result is None and "within 1 seconds" in alone.error


def test_compile_that_never_returns_is_still_unavailable(monkeypatch):
    real_run = yarax.subprocess.run

    def stuck(command, **kwargs):
        return real_run(
            [command[0], "-c", "import time; time.sleep(60)"], **kwargs
        )

    monkeypatch.setattr(yarax.subprocess, "run", stuck)
    with pytest.raises(yarax.CompileUnavailable):
        yarax.compile_isolated(
            RULE, timeout=1, translate=yarax.TranslateRequest()
        )


def test_damaged_translation_is_no_translation(monkeypatch):
    real_run = yarax.subprocess.run

    def truncated(command, **kwargs):
        done = real_run(command, **kwargs)
        done.stdout = done.stdout[:-5]
        return done

    monkeypatch.setattr(yarax.subprocess, "run", truncated)
    done = yarax.compile_isolated(RULE, translate=yarax.TranslateRequest())
    assert done.translation.result is None
    assert "damaged" in done.translation.error


def test_panic_in_the_child_is_no_translation(tmp_path, monkeypatch):
    fake_translator(
        tmp_path,
        monkeypatch,
        "raise RuntimeError('YARA query translator panicked')",
    )
    done = yarax.compile_isolated(RULE, translate=yarax.TranslateRequest())
    assert done.translation.result is None
    assert "panicked" in done.translation.error


# The setting


def test_off_by_default(env, monkeypatch):
    assert translator.mode() == translator.OFF
    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, RULE).query_hash
    assert len(calls) == 1 and "translate" not in calls[0]
    row = link(env)
    assert row.translator_mode is None and row.translation is None
    assert row.translator_query is None and row.yaraparse_query is None
    assert translator.report(env.db, job) == {"mode": "off"}
    assert sent_to_ursadb(env, monkeypatch, job) == OLD


def test_mode_with_a_typo_is_refused(monkeypatch):
    monkeypatch.setenv("YARAX_TRANSLATOR", "onn")
    app_config.yarax.clear_cache()
    with pytest.raises(ValueError):
        app_config.yarax.read()
    monkeypatch.undo()
    app_config.yarax.clear_cache()


def test_translator_needs_the_yarax_compile(env, monkeypatch, caplog):
    configure(monkeypatch, mode="off", translator="on")
    with caplog.at_level(logging.WARNING):
        assert translator.mode() == translator.OFF
        assert translator.mode() == translator.OFF
    warnings = [r for r in caplog.records if "stays off" in r.message]
    assert len(warnings) == 1 and "yarax.mode = shadow" in warnings[0].message
    assert submit(env, monkeypatch, RULE).query_hash
    assert env.rows_of(YaraxJob) == []


def test_without_the_package_the_setting_falls_back_to_off(
    env, monkeypatch, caplog
):
    configure(monkeypatch, translator="on")
    monkeypatch.setattr(yarax, "translator_build", lambda: None)
    calls = count_children(monkeypatch)
    with caplog.at_level(logging.WARNING):
        job = submit(env, monkeypatch, RULE).query_hash
    assert any("not installed" in r.message for r in caplog.records)
    assert link(env).translator_mode is None
    assert len(calls) == 1
    assert sent_to_ursadb(env, monkeypatch, job) == OLD


# Shadow mode


def test_shadow_stores_both_queries_and_sends_the_old_one(env, monkeypatch):
    configure(monkeypatch, translator="shadow")
    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, SIZED).query_hash
    assert len(calls) == 1
    row = link(env)
    assert row.translator_mode == "shadow"
    assert row.yaraparse_query == OLD
    assert row.translation["combined"] == MARKER
    assert row.translation["rules"][0]["patterns"][0]["id"] == "$a"
    assert row.translator_query is None and row.translator_note is None
    assert '"filesize": false' in row.translator_key
    assert sent_to_ursadb(env, monkeypatch, job) == OLD

    report = translator.report(env.db, job)
    assert report["mode"] == "shadow" and report["used"] == "yaraparse"
    assert report["yx2ursa_query"] == MARKER
    assert report["yaraparse_query"] == OLD
    assert report["rules"][0]["rule"] == "r"
    assert report["options"]["build"] == yarax.translator_build()


def test_shadow_never_sends_the_translators_query(env, monkeypatch):
    configure(monkeypatch, translator="shadow", translator_filesize="true")
    job = submit(env, monkeypatch, SIZED).query_hash
    assert "filesize" in link(env).translation["combined"]
    assert sent_to_ursadb(env, monkeypatch, job) == OLD


# On mode


def test_on_sends_the_translators_query(env, monkeypatch):
    configure(monkeypatch, translator="on", translator_filesize="true")
    job = submit(env, monkeypatch, SIZED).query_hash
    sized = f"({MARKER} & filesize < 1048576)"
    row = link(env)
    assert row.translator_query == sized and row.yaraparse_query == OLD
    assert sent_to_ursadb(env, monkeypatch, job) == sized
    assert translator.report(env.db, job)["used"] == "yx2ursa"
    # The job keeps the query it was admitted with.
    configure(monkeypatch, translator="off")
    assert sent_to_ursadb(env, monkeypatch, job) == sized


def test_on_without_filesize_by_default(env, monkeypatch):
    configure(monkeypatch, translator="on")
    job = submit(env, monkeypatch, SIZED).query_hash
    assert sent_to_ursadb(env, monkeypatch, job) == MARKER
    assert link(env).translator_query == MARKER


def on_but_unusable(env, monkeypatch, raw_yara=RULE):
    job = submit(env, monkeypatch, raw_yara).query_hash
    row = link(env)
    assert row.translator_mode == "on" and row.translator_query is None
    assert sent_to_ursadb(env, monkeypatch, job) == row.yaraparse_query
    assert translator.report(env.db, job)["used"] == "yaraparse"
    return row


def test_on_falls_back_when_yarax_rejects_the_rule(env, monkeypatch):
    configure(monkeypatch, translator="on")
    row = on_but_unusable(env, monkeypatch, ONLY_LIBYARA)
    assert row.translation is None
    assert row.translator_note == "YARA-X rejected the rule"


def test_on_falls_back_when_yarax_gives_no_answer(env, monkeypatch):
    configure(monkeypatch, translator="on")

    def nothing(*args, **kwargs):
        raise yarax.CompileUnavailable("no compiler today")

    monkeypatch.setattr(yarax, "compile_isolated", nothing)
    row = on_but_unusable(env, monkeypatch)
    assert "no compiler today" in row.translator_note


def test_on_falls_back_on_a_version_mismatch(env, tmp_path, monkeypatch):
    configure(monkeypatch, translator="on")
    fake_translator(
        tmp_path,
        monkeypatch,
        "return {'combined': '{414141}', 'rules': []}",
        version="1.24.0",
    )
    row = on_but_unusable(env, monkeypatch)
    assert row.translation is None
    assert "1.24.0 parser" in row.translator_note
    # YARA-X's own verdict on the rule is not touched by any of this.
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_on_falls_back_when_the_translator_crashes(env, tmp_path, monkeypatch):
    configure(monkeypatch, translator="on")
    fake_translator(tmp_path, monkeypatch, "import os; os.abort()")
    row = on_but_unusable(env, monkeypatch)
    assert "crashed" in row.translator_note
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_on_falls_back_when_the_translator_times_out_and_does_not_retry(
    env, tmp_path, monkeypatch
):
    configure(
        monkeypatch,
        translator="on",
        compile_timeout=3,
        compile_retry_after=600,
    )
    fake_translator(tmp_path, monkeypatch, "import time; time.sleep(60)")
    calls = count_children(monkeypatch)
    row = on_but_unusable(env, monkeypatch)
    assert "did not translate within 3 seconds" in row.translator_note
    assert env.rows(YaraxRuleset)[0].status == "compiled"
    # The next submission of the rule does not wait for it again.
    started = time.monotonic()
    row = on_but_unusable(env, monkeypatch)
    assert time.monotonic() - started < 2 and len(calls) == 1
    assert "did not translate" in row.translator_note


def test_on_falls_back_when_the_query_is_over_the_limit(env, monkeypatch):
    configure(monkeypatch, translator="on", translator_max_query=10)
    row = on_but_unusable(env, monkeypatch)
    assert row.translation["combined"] is None
    assert "over the limit of 10" in row.translator_note
    assert row.translation["rules"][0]["rule"] == "marker"


def test_on_falls_back_when_the_translator_has_no_constraint(
    env, tmp_path, monkeypatch
):
    configure(monkeypatch, translator="on")
    fake_translator(
        tmp_path, monkeypatch, "return {'combined': '{}', 'rules': []}"
    )
    row = on_but_unusable(env, monkeypatch)
    assert row.translation["combined"] == "{}"
    assert "no constraint" in row.translator_note


def test_on_never_sends_text_that_is_not_a_translator_query(
    env, tmp_path, monkeypatch
):
    configure(monkeypatch, translator="on")
    fake_translator(
        tmp_path,
        monkeypatch,
        """return {'combined': '{414243}; topology', 'rules': []}""",
    )
    row = on_but_unusable(env, monkeypatch)
    assert "not in the form expected" in row.translator_note


@pytest.mark.parametrize(
    "query",
    [
        "{4d41524b45525f414243}",
        "(({414243} | {444546}) & filesize < 1048576)",
        "(min 2 of ({414243}, {444546}, {474849}) & filesize <= 5)",
    ],
)
def test_real_translator_queries_are_in_the_form_expected(query):
    translation = yarax.Translation(result={"combined": query})
    assert translator.usable_query(translation) == query


def test_on_falls_back_when_compiles_are_all_busy(env, monkeypatch):
    configure(monkeypatch, translator="on", compile_concurrency=1)
    assert shadow.compile_slots().acquire(blocking=False)
    try:
        row = on_but_unusable(env, monkeypatch)
    finally:
        shadow.compile_slots().release()
    assert "too many" in row.translator_note


def test_broken_plan_never_fails_a_submission(env, monkeypatch):
    configure(monkeypatch, translator="on")

    def broken(*args, **kwargs):
        raise RuntimeError("bug")

    monkeypatch.setattr(translator, "usable_query", broken)
    job = submit(env, monkeypatch, RULE).query_hash
    assert link(env).translator_mode is None
    assert sent_to_ursadb(env, monkeypatch, job) == OLD


def test_unreadable_fallback_query_means_no_retry(env, monkeypatch):
    configure(monkeypatch, translator="on")
    job = env.db.get_job(submit(env, monkeypatch, RULE).query_hash)
    assert job.ursadb_query == MARKER
    assert translator.fallback_query(env.db, job, MARKER) == OLD
    broken = SimpleNamespace(session=lambda: 1 / 0)
    assert translator.fallback_query(broken, job, MARKER) is None


# Rules YARA-X already knows


def test_known_rule_reuses_the_translation_of_an_earlier_job(env, monkeypatch):
    configure(monkeypatch, translator="on")
    calls = count_children(monkeypatch)
    submit(env, monkeypatch, RULE)
    job = submit(env, monkeypatch, RULE).query_hash
    assert len(calls) == 1 and len(env.rows(YaraxRuleset)) == 1
    assert link(env).translator_query == MARKER
    assert sent_to_ursadb(env, monkeypatch, job) == MARKER


def test_known_rule_is_translated_again_when_the_options_change(
    env, monkeypatch
):
    # Compiled while the translator was off: the ruleset is there, a
    # translation is not.
    submit(env, monkeypatch, SIZED)
    configure(monkeypatch, translator="on")
    calls = count_children(monkeypatch)
    submit(env, monkeypatch, SIZED)
    assert len(calls) == 1 and calls[0]["compile"] is False
    assert link(env).translator_query == MARKER
    configure(monkeypatch, translator="on", translator_filesize="true")
    submit(env, monkeypatch, SIZED)
    assert len(calls) == 2 and len(env.rows(YaraxRuleset)) == 1
    assert "filesize" in link(env).translator_query


def test_known_rejected_rule_is_not_translated(env, monkeypatch):
    configure(monkeypatch, translator="on")
    submit(env, monkeypatch, ONLY_LIBYARA)
    calls = count_children(monkeypatch)
    on_but_unusable(env, monkeypatch, ONLY_LIBYARA)
    assert calls == []


def test_known_rule_is_translated_again_by_another_build(env, monkeypatch):
    # Same package version, different build: a fix to the translator
    # must not be hidden by what the build before it said.
    configure(monkeypatch, translator="on")
    real = importlib.import_module("yx2ursa")
    assert real.BUILD_ID.startswith(real.__version__ + "-")
    assert yarax.translator_build() == real.BUILD_ID
    submit(env, monkeypatch, RULE)
    old_key = link(env).translator_key
    assert real.BUILD_ID in old_key

    monkeypatch.setattr(
        yarax, "translator_build", lambda: "0.1.0-feedfacefeedface"
    )
    calls = count_children(monkeypatch)
    row = on_but_unusable(env, monkeypatch)
    # The earlier job's translation was not reused: the translator was
    # asked again. Here the build installed is not the one the server
    # thinks it runs, so its answer is not taken either.
    assert len(calls) == 1 and calls[0]["compile"] is False
    assert row.translator_key != old_key
    assert "0.1.0-feedfacefeedface was expected" in row.translator_note


def test_build_identity_is_read_once(monkeypatch):
    loads = []
    module = SimpleNamespace(BUILD_ID="0.1.0-0123456789abcdef")
    monkeypatch.setattr(yarax, "_translator_build", None)
    monkeypatch.setattr(
        yarax, "_load_translator", lambda: loads.append(1) or module
    )
    assert yarax.translator_build() == "0.1.0-0123456789abcdef"
    assert yarax.translator_build() == "0.1.0-0123456789abcdef"
    assert len(loads) == 1


def test_build_without_an_identity_counts_as_not_installed(monkeypatch):
    monkeypatch.setattr(yarax, "_translator_build", None)
    monkeypatch.setattr(yarax, "_load_translator", lambda: SimpleNamespace())
    assert yarax.translator_build() is None


def test_combined_query_size_is_reported_in_bytes():
    kept = yarax.slim_translation({"combined": "é" * 10, "rules": []}, 15)
    assert "is 20 bytes" in kept["combined_dropped"]


# ursadb refuses the translator's query


def run_select(env, monkeypatch, job_id, refuse):
    """Run the search's select with an ursadb that refuses some queries."""
    asked = []

    def ursa_query(self, text, taints=None, dataset=None):
        asked.append(text)
        if refuse(text):
            return {"error": "ursadb failed: syntax error"}
        return {"file_count": 0, "iterator": "it"}

    monkeypatch.setattr(UrsaDb, "query", ursa_query)
    monkeypatch.setattr(tasks, "Database", lambda *args: env.db)
    monkeypatch.setattr(
        tasks, "get_current_job", lambda: SimpleNamespace(origin="default")
    )
    monkeypatch.setattr(tasks.Agent, "ursa_url", "fake://ursa", raising=False)
    monkeypatch.setattr(
        tasks.Agent,
        "__init__",
        lambda self, group, db: vars(self).update(
            group_id=group,
            db=db,
            ursa=UrsaDb("fake://ursa"),
            plugins=PluginManager("", db),
        ),
    )
    token = env.rows_of(JobDelivery)[-1].token
    try:
        tasks.query_ursadb(job_id, token)
    except RuntimeError:
        pass
    return asked, env.db.get_job(job_id)


def test_query_ursadb_refuses_is_retried_with_the_old_parsers(
    env, monkeypatch
):
    configure(monkeypatch, translator="on", translator_filesize="true")
    job = submit(env, monkeypatch, SIZED).query_hash
    sized = sent_to_ursadb(env, monkeypatch, job)
    assert "filesize" in sized
    asked, after = run_select(env, monkeypatch, job, lambda q: "filesize" in q)
    assert asked == [sized, OLD]
    assert after.status == JobStatus.done
    # ursadb refusing everything still fails the search, after one retry.
    job = submit(env, monkeypatch, SIZED).query_hash
    asked, after = run_select(env, monkeypatch, job, lambda q: True)
    assert asked == [sized, OLD]
    assert after.status == JobStatus.incomplete


def test_refused_query_that_is_not_the_translators_is_not_retried(
    env, monkeypatch
):
    configure(monkeypatch, translator="shadow")
    job = submit(env, monkeypatch, RULE).query_hash
    asked, after = run_select(env, monkeypatch, job, lambda q: True)
    assert asked == [OLD]
    assert after.status == JobStatus.incomplete
