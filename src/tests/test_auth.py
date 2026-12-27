import asyncio
import base64
import importlib
import inspect
import os
import re
import subprocess
import sys
from contextlib import nullcontext
from unittest.mock import MagicMock, Mock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from sqlalchemy.exc import NoResultFound

app = importlib.import_module("..app", __package__)
db_module = importlib.import_module("..db", __package__)
config_module = importlib.import_module("..config", __package__)


async def request(path: str, token: str | None = None):
    headers = [(b"authorization", f"Bearer {token}".encode())] if token else []
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "headers": headers,
        "query_string": b"",
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 80),
    }
    messages = []
    request_sent = False

    async def receive():
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Future()

    async def send(message):
        messages.append(message)

    await app.app(scope, receive, send)
    start = next(m for m in messages if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in messages)
    return start["status"], dict(start["headers"]), body


async def request_status(path: str, token: str | None) -> int:
    status, _, _ = await request(path, token)
    return status


@pytest.fixture
def configure_db(monkeypatch):
    def configure(**config):
        fake_db = Mock()
        fake_db.get_mquery_config_key.side_effect = config.get
        fake_db.config = db_module.UserModelConfig(fake_db)
        fake_db.get_config.return_value = []
        fake_db.get_valid_jobs.return_value = []
        fake_db.told.return_value = False
        fake_db.session.return_value = MagicMock()
        monkeypatch.setattr(app.metrics, "_cache", (0.0, ""))
        monkeypatch.setattr(app, "db", fake_db)
        return fake_db

    return configure


def test_translation_of_unknown_job_returns_404(configure_db):
    fake_db = configure_db(auth_enabled="false")
    session = Mock()
    session.exec.return_value.one.side_effect = NoResultFound
    fake_db.session.return_value = nullcontext(session)

    with pytest.raises(HTTPException) as exc:
        app.job_translation("UNKNOWN")
    assert exc.value.status_code == 404


@pytest.mark.parametrize("path", ["/api/config", "/api/job", "/metrics"])
@pytest.mark.parametrize(
    "auth_enabled, default_roles, expected",
    [
        (True, None, 401),
        (True, "admin", 401),
        (False, None, 200),
    ],
)
def test_anonymous_role_gated_requests(
    configure_db, path, auth_enabled, default_roles, expected, monkeypatch
):
    fake_db = configure_db(
        auth_enabled=str(auth_enabled).lower(),
        auth_default_roles=default_roles,
    )

    monkeypatch.setattr(app.metrics, "exposition", lambda _: "")
    assert asyncio.run(request_status(path, token=None)) == expected
    if not auth_enabled and path == "/api/job":
        fake_db.get_valid_jobs.assert_called_once_with(None)


def test_signed_in_user_without_default_roles_uses_token_roles(configure_db):
    configure_db(auth_enabled="true", openid_client_id="mquery")
    assert set(app.get_user_roles(app.User({}))) == {app.UserRole.nobody}
    user = app.User({"resource_access": {"mquery": {"roles": ["user"]}}})
    assert app.UserRole.can_manage_queries in app.get_user_roles(user)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(app.is_admin(user=user))
    assert caught.value.status_code == 403


async def start_app():
    async with app.lifespan(app.app):
        pass


def test_startup_logs_unset_default_roles(configure_db, caplog):
    configure_db(auth_enabled="true")
    asyncio.run(start_app())
    assert "auth_default_roles is unset" in caplog.text


@pytest.mark.parametrize(
    "value, expected", [("", []), (" , user, ,", [app.UserRole.user])]
)
def test_empty_default_role_entries_are_ignored(configure_db, value, expected):
    fake_db = configure_db(auth_default_roles=value)
    asyncio.run(start_app())
    assert fake_db.config.auth_default_roles == expected


def test_startup_rejects_unknown_default_roles(configure_db):
    configure_db(auth_default_roles="user, missing")
    with pytest.raises(ValueError, match="auth_default_roles.*missing"):
        asyncio.run(start_app())


def test_config_edit_rejects_unknown_default_roles(monkeypatch):
    db = db_module.Database()
    session = Mock()
    session.exec.return_value.one_or_none.return_value = None
    monkeypatch.setattr(db, "session", Mock(return_value=nullcontext(session)))
    monkeypatch.setattr(app, "db", db)
    edit = app.RequestConfigEdit(
        plugin="Mquery", key="auth_default_roles", value="user, missing"
    )
    with pytest.raises(HTTPException) as caught:
        app.config_edit(edit)
    assert caught.value.status_code == 400
    assert "auth_default_roles" in caught.value.detail
    assert "missing" in caught.value.detail
    db.session.assert_not_called()


@pytest.mark.parametrize(
    "value, enabled",
    [
        (None, False),
        ("", False),
        (" OFF ", False),
        ("1", True),
        (" YES ", True),
        ("on", True),
    ],
)
def test_db_booleans_are_parsed_like_environment(configure_db, value, enabled):
    fake_db = configure_db(auth_enabled=value, query_allow_slow=value)
    assert fake_db.config.auth_enabled is enabled
    assert fake_db.config.query_allow_slow is enabled
    assert app.server().auth_enabled == str(enabled).lower()


def test_config_plugin_example_loads(monkeypatch):
    source = inspect.getsource(config_module)
    example = re.search(r"([\w.]+:GzipPlugin)", source)
    assert example is not None
    spec = example.group(1)
    plugins = importlib.import_module("..plugins", __package__)
    archive = importlib.import_module("..plugins.archive", __package__)
    monkeypatch.setitem(sys.modules, "mquery.plugins.archive", archive)
    assert plugins.load_plugins([spec])[0].__name__ == "GzipPlugin"
    assert "strict_submit" not in source


@pytest.mark.parametrize("batch, succeeds", [("0.1", False), ("0.2", True)])
def test_lane_boundaries_are_checked_on_startup(batch, succeeds):
    # Import from the directory above the package, so a module that shares
    # the package's name (app.py inside it) can't shadow the package.
    root = os.path.dirname(
        os.path.dirname(os.path.abspath(inspect.getfile(config_module)))
    )
    env = dict(
        os.environ,
        LANES_INTERACTIVE="0.2",
        LANES_BATCH=batch,
        PYTHONPATH=os.pathsep.join([root, *sys.path]),
    )
    result = subprocess.run(
        [sys.executable, "-c", f"import {config_module.__name__}"],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if succeeds:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert (
            "lanes.interactive must not be above lanes.batch" in result.stderr
        )


@pytest.mark.parametrize("allow_slow", ["true", "false"])
def test_slow_query_error_suggests_a_literal(
    configure_db, monkeypatch, allow_slow
):
    configure_db(query_allow_slow=allow_slow)
    admitted = app.admission.Admission()
    monkeypatch.setattr(app.admission, "admit_quietly", lambda *_: admitted)
    query = app.QueryRequestSchema(
        raw_yara="rule every { condition: true }", method="query"
    )
    with pytest.raises(HTTPException) as caught:
        app.query(query, app.User(None))
    assert caught.value.status_code == 400
    assert "literal" in caught.value.detail
    assert "http" not in caught.value.detail
    assert ("You can force a slow query" in caught.value.detail) == (
        allow_slow == "true"
    )


@pytest.mark.parametrize("path", ["/api/config", "/api/job", "/metrics"])
def test_authenticated_admin_can_access_role_gated_routes(
    configure_db, path, monkeypatch
):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    token = jwt.encode(
        {
            "aud": "account",
            "preferred_username": "administrator",
            "resource_access": {"mquery": {"roles": ["admin"]}},
        },
        key,
        algorithm="RS256",
    )
    configure_db(
        auth_enabled="true",
        auth_default_roles="nobody",
        openid_client_id="mquery",
        openid_secret=base64.b64encode(public_key).decode(),
    )

    monkeypatch.setattr(app.metrics, "exposition", lambda _: "")
    assert asyncio.run(request_status(path, token)) == 200


def test_metrics_can_be_made_public(configure_db, monkeypatch):
    configure_db(auth_enabled="true", auth_default_roles="nobody")
    config = app.app_config.mquery
    monkeypatch.setenv("MQUERY_METRICS_PUBLIC", "true")
    config.clear_cache()
    try:
        monkeypatch.setattr(app.metrics, "exposition", lambda _: "sample 0\n")
        status, headers, body = asyncio.run(request("/metrics"))
        assert status == 200
        assert headers[b"content-type"].startswith(
            b"text/plain; version=0.0.4"
        )
        assert body == b"sample 0\n"
    finally:
        monkeypatch.delenv("MQUERY_METRICS_PUBLIC")
        config.clear_cache()


def parse_metrics(body: bytes):
    assert body.endswith(b"\n")
    samples = {}
    for line in body.decode().splitlines():
        if line.startswith("#"):
            continue
        metric, value = line.rsplit(" ", 1)
        assert metric.startswith("mquery_") and metric not in samples
        samples[metric] = float(value)
    return samples
