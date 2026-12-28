"""The rule editor: YARA-X's errors while the rule is written, the same
ones a submission gets, and the module fields it completes."""

import asyncio
import json
import logging
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlmodel import SQLModel, col, create_engine, select, update

from .. import admission, app, quality, tasks
from ..config import app_config
from ..db import QUALITY_CHECK, Database, UserModelConfig
from ..lib import filerecord, yarax
from ..models.huntrange import HuntRange
from ..models.job import Job
from ..models.yarax import YaraxRuleset
from ..schema import (
    MAX_RULE_BYTES,
    LivehuntRuleSchema,
    QueryRequestSchema,
    RuleCheckSchema,
    RuleQualitySchema,
)
from .conftest import reset_database
from .test_index_backend import fake_ursadb, ursadb_hunt  # noqa: F401

GOOD = 'rule ok { strings: $a = "abc" condition: $a }'
# "ż" is two bytes in UTF-8 but one UTF-16 unit, as the editor counts;
# "😀" is four bytes, two UTF-16 units and one column for YARA-X.
UNKNOWN = 'rule r { strings: $a = "żółw" condition: $b }'
EMOJI = 'rule r {\n strings: $a = "😀😀"\n condition: $a and $b }'
SLOW = "rule slow { strings: $a = { 00 } condition: $a }"
# Carets under these are wider than the characters they mark.
WIDE = ['rule r { condition: "😀" + 1 == "x" }', "rule r { condition: 一二 }"]
REJECTED = [UNKNOWN, EMOJI, SLOW, 'include "x"\n' + GOOD, *WIDE]
JOINED_EMOJI = 'rule r { condition: "💻‍😀" + 1 == "x" }'
DUPLICATE = 'rule r { strings: $a = "a" $a = "b" condition: $a }'
MULTIPLE = JOINED_EMOJI + "\r\n" + DUPLICATE.replace("rule r", "rule s")


@pytest.fixture
def db(database_url, monkeypatch):
    db = Database()
    db.engine = create_engine(database_url)
    reset_database(db.engine)
    SQLModel.metadata.create_all(db.engine)
    monkeypatch.setattr(app, "db", db)
    yield db
    db.engine.dispose()


def check(source):
    return app.yara_check(RuleCheckSchema(raw_yara=source))


def utf16_slice(source, start, end):
    units = source.encode("utf-16-le")
    return units[2 * start : 2 * end].decode("utf-16-le")


def no_compile(*args, **kwargs):
    raise AssertionError("compiled")


def test_rule_that_compiles_has_no_errors(db):
    assert check(GOOD) == {"errors": []}


def test_the_check_says_why_the_index_is_no_help(db):
    weak = check("rule r { condition: uint16(0) == 0x5a4d }")["weak"]
    assert "Rule r: it has no text, hex or regex pattern" in weak


def test_a_rule_that_was_not_translated_gets_no_advice(db, monkeypatch):
    failed = yarax.Translation(error="it failed")
    monkeypatch.setattr(
        admission, "check", lambda *args: ({"errors": []}, failed)
    )
    assert check(GOOD) == {"errors": []}


def test_check_leaves_the_compiled_rules_in_the_child():
    assert yarax.compile_isolated(GOOD, keep_blob=False).blob == b""
    assert yarax.compile_isolated(GOOD).blob


@pytest.mark.parametrize("source", [UNKNOWN, EMOJI])
def test_error_points_at_the_code_in_editor_offsets(db, source):
    (error,) = check(source)["errors"]
    assert error["code"] == "E025"
    assert error["message"].startswith("unknown pattern `$b`")
    assert utf16_slice(source, error["start"], error["end"]) == "$b"


@pytest.mark.parametrize("source", REJECTED)
def test_errors_are_the_ones_a_submission_is_refused_with(db, source):
    (error,) = check(source)["errors"]
    with db.session() as session:
        assert session.exec(select(YaraxRuleset)).all() == []
    refused = admission.admit(db, source).error or ""
    title = error["message"].split("\n")[0]
    assert refused.startswith(f"error[{error['code']}]: {title}\n")
    # The submission says where in code points; the editor converts.
    before = utf16_slice(source, 0, error["start"])
    line, column = before.count("\n") + 1, len(before) - before.rfind("\n")
    assert f"--> line:{line}:{column}\n" in refused


@pytest.mark.parametrize("source", [*REJECTED, MULTIPLE])
def test_rule_submitted_before_is_not_compiled_again(db, monkeypatch, source):
    live = check(source)
    if source == MULTIPLE:
        joined, duplicate = live["errors"]
        assert (joined["start"], joined["end"]) == (20, 27)
        assert (
            utf16_slice(source, duplicate["start"], duplicate["end"]) == "$a"
        )
        assert "duplicate declaration" in duplicate["message"]
        assert "declared here for the first time" in duplicate["message"]
    admission.admit(db, source)
    admission.admit(db, GOOD)
    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    assert check(source) == live
    assert check(GOOD) == {"errors": []}


def test_old_rejected_verdict_is_checked_with_structured_diagnostics(db):
    live = check(MULTIPLE)
    with db.session() as session:
        session.add(
            YaraxRuleset(
                status="rejected",
                error="Old compiler message",
                **admission._ruleset_key(MULTIPLE, admission.options()),
            )
        )
        session.commit()
    assert check(MULTIPLE) == live


def test_many_errors_give_a_small_reply(monkeypatch):
    monkeypatch.setattr(admission, "_known", lambda *args: (None, None))
    source = "".join(f"rule r{i}{{condition:x}}\n" for i in range(30_000))
    result = check(source.ljust(MAX_RULE_BYTES))
    assert result["error_count"] == 30_000
    assert len(result["errors"]) == 100
    assert len(json.dumps(result)) < 32_768
    assert all(
        source[error["start"] : error["end"]] == "x"
        for error in result["errors"]
    )


def test_checks_never_take_a_submissions_slot(db, monkeypatch):
    monkeypatch.setattr(yarax, "compile_isolated", no_compile)
    with admission._check_slot:
        with pytest.raises(HTTPException) as caught:
            check(GOOD)
        assert caught.value.status_code == 503
        assert caught.value.detail == (
            "YARA-X could not check the rule right now, try again"
        )
        slots = admission.compile_slots()
        assert slots.acquire(blocking=False)
        slots.release()


@pytest.mark.parametrize(
    "failure, status",
    [
        (yarax.CompileTimeout("secret"), 422),
        (yarax.CompileUnavailable("secret"), 503),
    ],
)
def test_check_without_a_verdict_says_so_in_fixed_words(
    db, monkeypatch, failure, status
):
    def fail(*args, **kwargs):
        raise failure

    monkeypatch.setattr(yarax, "compile_isolated", fail)
    with pytest.raises(HTTPException) as caught:
        check(GOOD)
    assert caught.value.status_code == status
    assert "secret" not in caught.value.detail


def test_check_compiles_with_the_configured_externals(db, monkeypatch):
    rule = 'rule r { condition: filename == "x" }'
    assert check(rule)["errors"]
    monkeypatch.setenv("YARAX_EXTERNALS", "filename")
    app_config.yarax.clear_cache()
    try:
        assert check(rule)["errors"] == []
    finally:
        monkeypatch.delenv("YARAX_EXTERNALS")
        app_config.yarax.clear_cache()


async def call(method, path, body=None):
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "headers": [(b"content-type", b"application/json")],
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 80),
    }
    payload = json.dumps(body).encode() if body is not None else b""
    sent = False
    started = []

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": payload}
        await asyncio.Future()

    async def send(message):
        if message["type"] == "http.response.start":
            started.append(message["status"])

    await app.app(scope, receive, send)
    return started[0]


@pytest.fixture
def fake_db(monkeypatch):
    def configure(**config):
        fake = Mock()
        fake.get_mquery_config_key.side_effect = config.get
        fake.config = UserModelConfig(fake)
        monkeypatch.setattr(app, "db", fake)

    return configure


@pytest.mark.parametrize(
    "method, path, body",
    [
        ("POST", "/api/yara/check", {"raw_yara": GOOD}),
        ("GET", "/api/yara/modules", None),
    ],
)
def test_editor_routes_need_a_user_who_may_search(fake_db, method, path, body):
    fake_db(auth_enabled="true", auth_default_roles="nobody")
    assert asyncio.run(call(method, path, body)) == 401


def test_library_sources_are_for_admins():
    routes = [
        r for r in app.app.routes if r.path.startswith("/api/library/sources")
    ]
    assert len(routes) == 3
    for route in routes:
        assert [d.dependency for d in route.dependencies] == [app.is_admin]


def test_livehunt_update_accepts_null_source(fake_db, monkeypatch):
    fake_db(auth_enabled="false")
    monkeypatch.setattr(
        app.livehunt, "list_rules", lambda *a: {"rules": [{"id": 1}]}
    )
    save = Mock(return_value=({"id": 1, "enabled": False}, 2))
    monkeypatch.setattr(app.livehunt, "save_rule", save)
    assert (
        asyncio.run(
            call(
                "PUT",
                "/api/livehunt/rules/1",
                {"raw_yara": None, "enabled": False},
            )
        )
        == 200
    )
    assert save.call_args.kwargs["raw_yara"] is None
    assert save.call_args.kwargs["enabled"] is False


@pytest.mark.parametrize(
    "raw_yara, ok",
    [
        ("/" * MAX_RULE_BYTES, True),
        ("/" * (MAX_RULE_BYTES + 1), False),
        # A quarter as many characters, but as many bytes.
        ("😀" * (MAX_RULE_BYTES // 4 + 1), False),
        ("rule \ud800", False),
    ],
)
def test_rule_source_is_bounded_and_well_formed(fake_db, raw_yara, ok):
    fake_db(auth_enabled="false")
    body = {"raw_yara": raw_yara}
    if not ok:
        assert asyncio.run(call("POST", "/api/yara/check", body)) == 422
    makers = [
        lambda: RuleCheckSchema(raw_yara=raw_yara),
        lambda: LivehuntRuleSchema(raw_yara=raw_yara),
        lambda: QueryRequestSchema(
            raw_yara=raw_yara,
            method="query",
            files_limit=None,
            reference=None,
        ),
    ]
    for make in makers:
        if ok:
            make()
        else:
            with pytest.raises(ValidationError):
                make()


def test_modules_list_functions_yarax_accepts():
    modules = app.yara_modules()
    assert modules["pe"]["imphash"] == [""]
    assert modules["math"]["entropy"] == ["int, int", "string"]
    values = dict(int="0", float="0.0", bool="true", string='""', regexp="/a/")

    def calls(node, path):
        for name, child in (node or {}).items():
            if isinstance(child, dict):
                yield from calls(child, f"{path}.{name}")
            elif child is not None:
                for args in child:
                    types = args.split(", ") if args else []
                    call = ", ".join(values[t] for t in types)
                    yield f"{path}.{name}({call})"

    for module, node in modules.items():
        for call in calls(node, module):
            yarax.yara_x.compile(
                f'import "{module}" rule r {{ condition: defined {call} }}'
            )


def test_modules_list_fields_yarax_accepts():
    modules = app.yara_modules()
    assert {"pe", "elf", "math", "hash"} <= set(modules)
    if not filerecord.usable():
        pytest.skip("protos are from another YARA-X")
    assert "name" in modules["pe"]["sections"]
    assert modules["pe"]["MACHINE_I386"] is None
    yarax.yara_x.compile(
        'import "pe" rule r { condition: pe.sections[0].name == "x" '
        "and pe.machine == pe.MACHINE_I386 }"
    )


EVERY = "rule e { condition: true }"
HIT_RULE = """rule r { strings: $a = "HIT" condition: $a }
rule t { strings: $a = "two" condition: $a }"""


@pytest.fixture
def sets(ursadb_hunt, fake_ursadb, monkeypatch, tmp_path):  # noqa: F811
    """For the rule quality check: a goodware group with two hits in four
    files, and a family group of three files that misses one. The default
    group matches too."""
    db = ursadb_hunt.db
    ursadb_hunt.add_files([("d", b"HIT")])
    for group, contents in {
        "good": [b"HIT one", b"clean", b"HIT two", b"clean"],
        "fam": [b"HIT", b"no", b"HIT"],
    }.items():
        db.register_active_agent(group, {}, [])
        paths = []
        for n, content in enumerate(contents):
            path = tmp_path / f"{group}{n}"
            path.write_bytes(content)
            paths.append(str(path))
        ids = db.register_catalog_files(group, paths, {})
        segment = ursadb_hunt.segment(f"{group}.seg", ids)
        db.publish_generation(group, ids[-1], [segment])
    monkeypatch.setenv("QUALITY_GOODWARE_GROUP", "good")
    monkeypatch.setenv("QUALITY_FAMILY_GROUP", "fam")
    app_config.quality.clear_cache()

    def work(seconds):
        for group in ("good", "fam"):
            while (claim := db.lease(group)) is not None:
                tasks.run_claim(db, group, claim)

    monkeypatch.setattr(quality, "sleep", work)
    yield db
    app_config.quality.clear_cache()


def quality_check(raw_yara=HIT_RULE, family_group=None):
    data = RuleQualitySchema(raw_yara=raw_yara, family_group=family_group)
    return app.yara_quality(data, app.User(None))


def jobs_left(db):
    with db.session() as session:
        return session.exec(select(Job)).all()


def test_the_check_counts_goodware_hits_and_family_misses(sets, tmp_path):
    found = quality_check()
    assert "index" not in found
    good, fam = found["goodware"], found["family"]
    assert (good["files"], good["matched"], good["complete"]) == (4, 2, True)
    assert [(hit["path"], hit["rules"]) for hit in good["hits"]] == [
        (str(tmp_path / "good0"), ["r"]),
        (str(tmp_path / "good2"), ["r", "t"]),
    ]
    assert good["rules"] == {"r": 2, "t": 1}
    assert all(len(hit["sha256"]) == 64 for hit in good["hits"])
    assert good["text"].startswith("False positives: 2 of 4 files of good")
    assert (fam["files"], fam["matched"], fam["rules"]) == (3, 2, {"r": 2})
    assert fam["misses"] == [str(tmp_path / "fam1")]
    assert fam["text"].startswith("Recall: 2 of 3 files of fam match")
    # The family search is kept, to say why it missed, out of job lists
    # and with no ledger.
    assert [job.id for job in jobs_left(sets)] == [fam["job"]]
    assert sets.get_valid_jobs(None) == []
    with sets.session() as session:
        assert session.exec(select(HuntRange)).all() == []
    plugins = tasks.PluginManager("", sets)
    why = app.job_explain(fam["job"], fam["misses"][0], plugins)
    assert why["stage"] == "condition_false"
    # The next check, once this one ended, keeps only its own.
    with sets.session() as session:
        ended = update(Job).values(finished=col(Job.finished) - 2)
        session.execute(ended)
        session.commit()
    again = quality_check()["family"]["job"]
    assert [job.id for job in jobs_left(sets)] == [again]


def test_a_check_takes_configured_families_only(sets, monkeypatch):
    monkeypatch.setenv("QUALITY_FAMILY_GROUP", "fam, good")
    app_config.quality.clear_cache()
    answer = quality_check(raw_yara=EVERY, family_group="good")
    assert "Rule e: it has no text" in answer["index"]["text"]
    found = answer["family"]
    assert (found["groups"], found["files"], found["matched"]) == (
        ["good"],
        4,
        4,
    )
    assert "job" not in found and jobs_left(sets) == []
    with pytest.raises(app.HTTPException) as refused:
        quality_check(family_group="fam,default")
    assert refused.value.status_code == 400


def test_a_check_reports_what_it_found_by_its_deadline(sets, monkeypatch):
    monkeypatch.setenv("QUALITY_TIMEOUT", "1")
    app_config.quality.clear_cache()
    monkeypatch.setattr(quality, "sleep", lambda seconds: None)
    found = quality_check()
    assert not found["goodware"]["complete"]
    assert found["goodware"]["text"].startswith(
        "False positives: at least 0 of 4 files"
    )
    assert found["family"]["misses"] is None
    assert jobs_left(sets) == []


def test_a_missing_set_is_one_line(sets, monkeypatch):
    monkeypatch.delenv("QUALITY_GOODWARE_GROUP")
    app_config.quality.clear_cache()
    found = quality_check()
    assert found["goodware"] == {
        "text": "False positives: no goodware set configured."
    }
    assert found["family"]["matched"] == 2
    monkeypatch.setenv("QUALITY_GOODWARE_GROUP", "good")
    monkeypatch.delenv("QUALITY_FAMILY_GROUP")
    app_config.quality.clear_cache()
    assert quality_check()["family"] == {
        "text": "Recall: no family set configured."
    }
    monkeypatch.delenv("QUALITY_GOODWARE_GROUP")
    app_config.quality.clear_cache()
    assert quality_check() == {
        "text": "No goodware or family set is configured."
    }


def test_a_check_needs_the_rights_to_read_what_it_finds(sets, monkeypatch):
    (route,) = [r for r in app.app.routes if r.path == "/api/yara/quality"]
    needed = {d.call for d in route.dependant.dependencies}
    assert {app.can_manage_queries, app.can_view_queries} <= needed

    def forbidden(user):
        raise app.HTTPException(403)

    # Without the right to explanations, no search is kept for them.
    monkeypatch.setattr(app.can_download_files, "check", forbidden)
    found = quality_check()["family"]
    assert found["misses"] and "job" not in found
    assert jobs_left(sets) == []


def test_a_check_waits_for_no_free_slot(sets, monkeypatch):
    monkeypatch.setattr(quality, "_SLOTS", quality.BoundedSemaphore(1))
    quality._SLOTS.acquire()
    with pytest.raises(app.HTTPException) as busy:
        quality_check()
    assert busy.value.status_code == 503
    quality._SLOTS.release()
    assert quality_check(EVERY)["goodware"]["complete"]
    assert jobs_left(sets) == []


@pytest.mark.parametrize(
    "rule, refusal",
    [
        ("rule r { condition: $a }", "YARA-X rejected the rule"),
        ("// nothing", "No rule was specified."),
        ('import "pe"', "No rule was specified."),
        (EVERY, "require a full Yara scan"),
    ],
)
def test_a_check_refuses_what_a_search_would(sets, rule, refusal):
    sets.set_config_key("Mquery", "query_allow_slow", "false")
    with pytest.raises(app.HTTPException, match=refusal) as refused:
        quality_check(rule)
    assert refused.value.status_code == 400
    assert jobs_left(sets) == []


def test_a_check_cleans_up_after_a_failure_and_a_dead_check(sets, monkeypatch):
    def broken(*args):
        raise RuntimeError("broken")

    with monkeypatch.context() as patch:
        patch.setattr(quality, "_summary", broken)
        with pytest.raises(RuntimeError):
            quality_check()
    assert jobs_left(sets) == []
    # A check whose web process died left a search: the next check, of
    # anyone, removes it once no check could be waiting for it.
    good = {"good": sets.get_active_agents()["good"]}
    left = sets.create_search_task(
        "quality check", "someone", HIT_RULE, 0, QUALITY_CHECK, good, "{}", []
    )
    with sets.session() as session:
        session.execute(
            update(Job).where(col(Job.id) == left).values(submitted=0)
        )
        session.commit()
    quality_check(EVERY)
    assert jobs_left(sets) == []


def test_a_worker_whose_search_was_removed_says_so_quietly(
    sets,
    ursadb_hunt,  # noqa: F811
    caplog,
    monkeypatch,
):
    job_id = ursadb_hunt.submit()
    claim = sets.lease("default")
    sets.remove_query(job_id)
    monkeypatch.setattr(sets, "lease", lambda *args: claim)
    with caplog.at_level(logging.INFO):
        assert tasks.work_once(sets, "default")
    assert [r.levelname for r in caplog.records] == ["INFO"]
    assert "it is gone" in caplog.records[0].getMessage()


@pytest.mark.parametrize("other", ["same", "another", "remove"])
def test_concurrent_checks(sets, monkeypatch, other):
    """While one check waits, a second one runs (by the same user, from a
    second tab, or another one), or its searches are removed."""
    work, second = quality.sleep, {}

    def meanwhile(seconds):
        if not second:
            second["found"] = None
            if other == "remove":
                for job in jobs_left(sets):
                    sets.remove_query(job.id)
            else:
                user = app.User({"preferred_username": other})
                data = RuleQualitySchema(raw_yara=HIT_RULE)
                second["found"] = app.yara_quality(data, user)
        work(seconds)

    monkeypatch.setattr(quality, "sleep", meanwhile)
    first = app.yara_quality(
        RuleQualitySchema(raw_yara=HIT_RULE),
        app.User({"preferred_username": "same"}),
    )
    if other == "remove":
        assert first["family"]["complete"] is False
        assert "removed" in first["family"]["text"]
        return
    kept = {found["family"]["job"] for found in (first, second["found"])}
    assert {job.id for job in jobs_left(sets)} == kept


def test_a_search_may_not_pass_for_a_check():
    data = QueryRequestSchema(
        method="query", raw_yara=HIT_RULE, reference=QUALITY_CHECK
    )
    with pytest.raises(HTTPException, match="reserved") as refused:
        app.query(data, app.User(None))
    assert refused.value.status_code == 400


def test_a_set_that_cannot_be_searched_leaves_the_check_incomplete(
    sets, monkeypatch
):
    # Configured, but no such group: unlike an unset one, the check did
    # not run, and a CI gate on it must not pass.
    monkeypatch.setenv("QUALITY_GOODWARE_GROUP", "gone")
    app_config.quality.clear_cache()
    assert quality_check()["goodware"] == {
        "text": "False positives: no group gone.",
        "complete": False,
    }


def reformat(source):
    return app.yara_format(RuleCheckSchema(raw_yara=source))["raw_yara"]


def test_format_tidies_the_layout_and_leaves_the_words():
    messy = (
        'rule a{strings: $a="a  b" $h={4D ??}/* c */ condition:any of them}'
    )
    tidy = reformat(messy)
    assert tidy.startswith("rule a {\n  strings:\n")
    assert '$a = "a  b"' in tidy
    assert "".join(tidy.split()) == "".join(messy.split())
    assert reformat(tidy) == tidy


def test_format_refuses_a_rule_that_would_hold_the_server():
    with pytest.raises(HTTPException) as error:
        reformat(GOOD + " " * app.MAX_FORMAT_BYTES)
    assert error.value.status_code == 422


def test_format_refuses_to_change_a_rule(monkeypatch):
    class Lossy:
        def format(self, source, out):
            out.write(source.read()[:-1])

    monkeypatch.setattr(yarax.yara_x, "Formatter", Lossy)
    with pytest.raises(HTTPException) as error:
        reformat(GOOD)
    assert error.value.status_code == 422


def test_format_survives_a_formatter_panic(monkeypatch):
    class PanicException(BaseException):
        pass

    class Panicking:
        def format(self, source, out):
            raise PanicException("boom")

    monkeypatch.setattr(yarax.yara_x, "Formatter", Panicking)
    assert yarax.format_rule(GOOD) is None
