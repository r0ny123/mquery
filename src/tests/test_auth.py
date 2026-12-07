import asyncio
import base64
import importlib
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
