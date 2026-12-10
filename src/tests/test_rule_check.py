"""The rule editor: YARA-X's errors while the rule is written, the same
ones a submission gets, and the module fields it completes."""

import asyncio
import json
from unittest.mock import Mock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlmodel import SQLModel, create_engine, select

from .. import admission, app
from ..config import app_config
from ..db import Database, UserModelConfig
from ..lib import filerecord, yarax
from ..models.yarax import YaraxRuleset
from ..schema import (
    MAX_RULE_BYTES,
    LivehuntRuleSchema,
    QueryRequestSchema,
    RuleCheckSchema,
)
from .conftest import reset_database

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
    monkeypatch.setattr(admission, "_known", lambda *args: None)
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
        assert check(rule) == {"errors": []}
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
    assert len(routes) == 4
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
