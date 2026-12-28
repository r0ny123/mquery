"""The yx2ursa translator in the submission path: what is stored and
sent, and that a rule it can't plan is a full scan, never a narrower
search."""

import importlib
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from .. import translator
from ..config import app_config
from ..lib import yarax
from ..models.yarax import YaraxJob, YaraxRuleset
from . import test_admission
from .test_admission import (
    RULE,
    SLOW_PATTERN,
    SLOW_TO_COMPILE,
    configure,
    submit,
)

env = test_admission.env

MARKER = "{4d41524b45525f414243}"
SIZED = (
    'rule r { strings: $a = "MARKER_ABC" condition: $a and filesize < 1MB }'
)
TWO_RULES = """
rule first { strings: $a = "MARKER_ABC" condition: $a }
rule second { strings: $b = "OTHER_DEF" condition: $b }
"""


def link(env):
    return max(env.rows(YaraxJob), key=lambda row: row.job_id)


def fake_translator(tmp_path, monkeypatch, body, version=None):
    """Put a stand-in yx2ursa module in front of the real one, for the
    compile child only."""
    version = version or yarax.engine_version()
    (tmp_path / "fake").mkdir(exist_ok=True)
    (tmp_path / "fake" / "yx2ursa.py").write_text(
        f"PARSER_VERSION = {version!r}\n"
        f"BUILD_ID = {yarax.translator_build()!r}\n"
        "def translate(source, relaxed_re=False, limits=None, *, "
        f"filesize=True, near=None):\n    {body}\n"
    )
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "fake"))
    monkeypatch.setattr(yarax, "_forker", None)


def count_children(monkeypatch):
    """Collect the request of every child process."""
    calls = []
    real_run = yarax._run_child

    def spy(request, timeout):
        calls.append(request)
        return real_run(request, timeout)

    monkeypatch.setattr(yarax, "_run_child", spy)
    return calls


def sent_to_ursadb(env, job_id):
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


def test_submission_translation_includes_filesize():
    sized = yarax.translate_rules(SIZED, translator.request(yarax.Options()))
    assert sized["combined"] == f"({MARKER} & filesize < 1048576)"


@pytest.fixture
def config(monkeypatch, request):
    request.addfinalizer(app_config.yarax.clear_cache)
    return lambda **values: configure(monkeypatch, **values)


def test_near_nodes_only_when_configured(config):
    off = translator.request(yarax.Options())
    module = importlib.import_module("yx2ursa")
    today = module.translate(RULE, relaxed_re=False, filesize=True)
    plain = yarax.translate_rules(RULE, off)
    assert json.dumps(plain) == json.dumps(
        yarax.slim_translation(today, off.max_query)
    )
    assert '"near"' not in json.dumps(plain["combined_ir"])

    config(translator_near="true")
    on = translator.request(yarax.Options())
    assert on.near == 256
    near = yarax.translate_rules(RULE, on)
    assert near["combined_ir"]["near"] == plain["combined_ir"]
    assert near["combined"] == plain["combined"]
    assert translator.request_key(on) != translator.request_key(off)


@pytest.mark.parametrize(
    "value, span", [("false", 0), ("on", 256), ("0", 0), ("512", 512)]
)
def test_near_setting_is_a_switch_or_a_span(config, value, span):
    config(translator_near=value)
    assert app_config.yarax.translator_near == span


@pytest.mark.parametrize("value", ["2", "7"])
def test_near_setting_rejects_tiny_spans(config, value):
    config(translator_near=value)
    with pytest.raises(ValueError, match="use true"):
        _ = app_config.yarax.translator_near


def test_size_only_range_is_usable_by_ursadb():
    result = yarax.translate_rules(
        "rule r { condition: filesize > 1 and filesize <= 64 }",
        translator.request(yarax.Options()),
    )
    assert translator.usable_query(yarax.Translation(result=result)) == (
        "(filesize > 1 & filesize <= 64)"
    )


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
    assert kept["rules"][-1] == {
        "rule": "r399",
        "all": False,
        "private": False,
        "has_literal": True,
        "omitted": True,
    }
    # Whole entries or none: a query that is listed is the real one.
    for rule in kept["rules"]:
        assert rule.get("omitted") or rule["query"].startswith("{4d41")


def test_omitted_rule_details_do_not_change_slow_query_admission():
    source = "\n".join(
        f'private rule p{i} {{ strings: $a = "MARKER_{i:05}" condition: $a }}'
        for i in range(300)
    )
    source += "\nrule sized { condition: filesize > 0 }\n" + RULE
    source += "\nprivate rule spare { condition: filesize > 0 }"
    wanted = yarax.TranslateRequest(max_query=2000, filesize=True)
    kept = yarax.translate_rules(source, wanted)
    assert all(rule["omitted"] for rule in kept["rules"][-3:])
    admitted = SimpleNamespace(
        translation=yarax.Translation(result=kept), translator_key=None
    )
    plan = translator.plan(admitted)
    assert plan.query == f"(filesize > 0 | {MARKER})"
    assert plan.slow_rules() == ["sized"]
    assert plan.advice() is None  # Nothing left to tell why from.


@pytest.mark.parametrize(
    "strings, condition, why",
    [
        ("", "uint16(0) == 0x5a4d", "no text, hex or regex pattern"),
        (
            "$b = /[a-z]{5}[0-9]+/",
            "any of them",
            "can't use $b (under 3 fixed",
        ),
        ("$b = /abcdef|xy/", "$b", "can't use $b (under 3 fixed"),
        ("", "#a + #a > 3", "can't use a comparison."),
        ("", "filesize < 9 and not $a", "can't use a comparison, `not`."),
        ("", "not $a", "can't use `not`."),
        ("", "none of them", "can't use the count of an `of`."),
        ("$b = { 41 ?? 42 }", "$a or $b", "can't use $b (under 3 fixed"),
        ("$b = { 41 ?? 42 }", "$b or not $a", "too many variants), `not`."),
        ("$b = { 41 ?? 42 }", "$a and $b", None),
        ("", 'hash.md5(0, filesize) == "' + "0" * 32 + '"', None),
    ],
)
def test_advice_says_why_the_index_is_no_help(strings, condition, why):
    text = (
        '$a = "MARKER_ABC"'
        if any(use in condition for use in ("$a", "#a", "them"))
        else ""
    )
    declared = f"strings: {text} {strings}" if text or strings else ""
    source = f'import "hash" rule r {{ {declared} condition: {condition} }}'
    result = yarax.translate_rules(source, yarax.TranslateRequest())
    plan = translator.plan(
        SimpleNamespace(
            translation=yarax.Translation(result=result), translator_key=None
        )
    )
    advice = plan.advice()
    if why is None:
        assert advice is None
    else:
        assert why.lower() in advice.lower()


def test_advice_names_a_few_rules_and_counts_the_rest():
    source = RULE + "".join(
        f"\nrule every{i} {{ condition: true }}" for i in range(5)
    )
    result = yarax.translate_rules(source, yarax.TranslateRequest())
    admitted = SimpleNamespace(
        translation=yarax.Translation(result=result), translator_key=None
    )
    advice = translator.plan(admitted).advice()
    assert "Rule every0:" in advice and "Rule every2:" in advice
    assert "every3" not in advice and "Rules not shown: 2." in advice


def test_a_query_over_the_limit_is_not_called_weak():
    wanted = yarax.TranslateRequest(max_query=10)
    result = yarax.translate_rules(RULE, wanted)
    admitted = SimpleNamespace(
        translation=yarax.Translation(result=result), translator_key=None
    )
    plan = translator.plan(admitted)
    assert plan.query == "{}" and plan.advice() is None


def test_a_rule_the_translator_gave_up_on_is_not_called_weak():
    many = " ".join(f'$s{i} = "{i:05} a program" xor' for i in range(40))
    source = f"private rule p {{ strings: {many} condition: any of them }}"
    source += "rule r { condition: p }"
    result = yarax.translate_rules(source, yarax.TranslateRequest())
    assert result["rules"][0]["fallbacks"] == ["rule size budget exceeded"]
    admitted = SimpleNamespace(
        translation=yarax.Translation(result=result), translator_key=None
    )
    assert translator.plan(admitted).advice() is None


# The child process


def test_compile_and_translation_come_from_one_child(monkeypatch):
    calls = count_children(monkeypatch)
    done = yarax.compile_isolated(RULE, translate=yarax.TranslateRequest())
    assert len(calls) == 1 and calls[0]["translate"]["filesize"] is True
    assert done.translation.result["combined"] == MARKER
    assert done.translation.error is None
    assert done.translation.elapsed_ns > 0
    assert done.sha256 == yarax.compile_rules(RULE).sha256
    # Nobody asked: no translation, and the old reply format.
    assert yarax.compile_isolated(RULE).translation is None


def test_rejected_rule_is_not_translated():
    with pytest.raises(yarax.RuleRejected):
        yarax.compile_isolated(
            SLOW_PATTERN, translate=yarax.TranslateRequest()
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
    assert done.sha256 == yarax.compile_rules(RULE).sha256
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
    assert done.sha256 == yarax.compile_rules(RULE).sha256
    assert done.translation.result is None
    assert "did not translate within 3 seconds" in done.translation.error
    alone = yarax.translate_isolated(RULE, yarax.TranslateRequest(), timeout=1)
    assert alone.result is None and "within 1 seconds" in alone.error


def test_compile_that_never_returns_is_still_unavailable():
    with pytest.raises(yarax.CompileTimeout):
        yarax.compile_isolated(
            SLOW_TO_COMPILE, timeout=1, translate=yarax.TranslateRequest()
        )


def test_damaged_translation_is_no_translation(monkeypatch):
    real_run = yarax._run_child

    def truncated(request, timeout):
        output, code = real_run(request, timeout)
        return output[:-5], code

    monkeypatch.setattr(yarax, "_run_child", truncated)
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


# Submission


def test_submission_stores_the_translation_and_sends_its_query(
    env, monkeypatch
):
    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, SIZED).query_hash
    assert len(calls) == 1
    sized = f"({MARKER} & filesize < 1048576)"
    row = link(env)
    assert row.translation["combined"] == sized
    assert row.translation["rules"][0]["patterns"][0]["id"] == "$a"
    assert row.translator_note is None
    assert '"filesize": true' in row.translator_key
    assert sent_to_ursadb(env, job) == sized

    report = translator.report(env.db, job)
    assert report["query"] == sized and report["note"] is None
    assert report["rules"][0]["rule"] == "r"
    assert report["options"]["build"] == yarax.translator_build()


def unplanned(env, monkeypatch, raw_yara=RULE):
    """Submit a rule the translator has no query for: it is a full scan,
    and only goes ahead as one."""
    env.db.set_config_key("Mquery", "query_allow_slow", "true")
    job = submit(env, monkeypatch, raw_yara, force_slow_queries=True)
    job = job.query_hash
    assert sent_to_ursadb(env, job) == translator.EVERY_FILE
    assert translator.report(env.db, job)["query"] == translator.EVERY_FILE
    return link(env)


def test_version_mismatch_is_a_full_scan(env, tmp_path, monkeypatch):
    fake_translator(
        tmp_path,
        monkeypatch,
        "return {'combined': '{414141}', 'rules': []}",
        version="1.24.0",
    )
    row = unplanned(env, monkeypatch)
    assert row.translation is None
    assert "1.24.0 parser" in row.translator_note
    # YARA-X's own verdict on the rule is not touched by any of this.
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_translator_crash_is_a_full_scan(env, tmp_path, monkeypatch):
    fake_translator(tmp_path, monkeypatch, "import os; os.abort()")
    row = unplanned(env, monkeypatch)
    assert "crashed" in row.translator_note
    assert env.rows(YaraxRuleset)[0].status == "compiled"


def test_translator_timeout_is_a_full_scan_and_is_not_retried(
    env, tmp_path, monkeypatch
):
    configure(monkeypatch, compile_timeout=3, compile_retry_after=600)
    fake_translator(tmp_path, monkeypatch, "import time; time.sleep(60)")
    calls = count_children(monkeypatch)
    row = unplanned(env, monkeypatch)
    assert "did not translate within 3 seconds" in row.translator_note
    assert env.rows(YaraxRuleset)[0].status == "compiled"
    # The next submission of the rule does not wait for it again.
    started = time.monotonic()
    row = unplanned(env, monkeypatch)
    assert time.monotonic() - started < 2 and len(calls) == 1
    assert "did not translate" in row.translator_note


def test_query_over_the_limit_is_a_full_scan(env, monkeypatch):
    configure(monkeypatch, translator_max_query=10)
    row = unplanned(env, monkeypatch)
    assert row.translation["combined"] is None
    assert "over the limit of 10" in row.translator_note
    assert row.translation["rules"][0]["rule"] == "marker"


def test_no_constraint_is_a_full_scan(env, tmp_path, monkeypatch):
    fake_translator(
        tmp_path, monkeypatch, "return {'combined': '{}', 'rules': []}"
    )
    row = unplanned(env, monkeypatch)
    assert row.translation["combined"] == "{}"
    assert "no constraint" in row.translator_note


def test_text_that_is_not_a_translator_query_is_never_sent(
    env, tmp_path, monkeypatch
):
    fake_translator(
        tmp_path,
        monkeypatch,
        """return {'combined': '{414243}; topology', 'rules': []}""",
    )
    row = unplanned(env, monkeypatch)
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


# Rules YARA-X already knows


def test_known_rule_reuses_the_translation_of_an_earlier_job(env, monkeypatch):
    calls = count_children(monkeypatch)
    submit(env, monkeypatch, RULE)
    job = submit(env, monkeypatch, RULE).query_hash
    assert len(calls) == 1 and len(env.rows(YaraxRuleset)) == 1
    assert sent_to_ursadb(env, job) == MARKER


def test_known_rule_is_translated_again_if_omitted_details_are_old(
    env, monkeypatch
):
    submit(env, monkeypatch, RULE)
    row = link(env)
    assert row.translation is not None and "combined_ir" in row.translation
    with env.db.session() as session:
        row.translation = {
            **row.translation,
            "rules": [{"rule": "marker", "all": False, "omitted": True}],
        }
        session.add(row)
        session.commit()

    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, RULE).query_hash
    assert len(calls) == 1 and calls[0]["compile"] is False
    assert sent_to_ursadb(env, job) == MARKER


def test_known_rule_is_translated_again_if_sizes_were_disabled(
    env, monkeypatch
):
    request = translator.request
    with monkeypatch.context() as legacy:
        legacy.setattr(
            translator,
            "request",
            lambda opts: request(opts)._replace(filesize=False),
        )
        old_job = submit(env, legacy, SIZED).query_hash

    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, SIZED).query_hash
    assert len(calls) == 1 and calls[0]["compile"] is False
    assert len(env.rows(YaraxRuleset)) == 1
    assert sent_to_ursadb(env, job) == f"({MARKER} & filesize < 1048576)"
    assert sent_to_ursadb(env, old_job) == MARKER


def test_known_rule_is_translated_again_when_near_is_turned_on(
    env, monkeypatch
):
    old_job = submit(env, monkeypatch, RULE).query_hash
    configure(monkeypatch, translator_near="true")
    calls = count_children(monkeypatch)
    job = submit(env, monkeypatch, RULE).query_hash
    assert len(calls) == 1 and calls[0]["compile"] is False
    assert sent_to_ursadb(env, job) == sent_to_ursadb(env, old_job)
    assert "near" in link(env).translation["combined_ir"]


def test_known_rejected_rule_is_not_translated(env, monkeypatch):
    with pytest.raises(HTTPException):
        submit(env, monkeypatch, SLOW_PATTERN)
    calls = count_children(monkeypatch)
    with pytest.raises(HTTPException):
        submit(env, monkeypatch, SLOW_PATTERN)
    assert calls == []


def test_known_rule_is_translated_again_by_another_build(env, monkeypatch):
    # Same package version, different build: a fix to the translator
    # must not be hidden by what the build before it said.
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
    row = unplanned(env, monkeypatch)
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
