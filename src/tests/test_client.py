import asyncio
from functools import partial
import hashlib
import json

import httpx
import pytest

from mquery_client import AsyncClient, Client, WaitTimeout
from mquery_client import cli, client as sdk

RULE = 'rule needle { strings: $a = "needle" condition: $a }'
JOB = {"id": "hunt", "status": "done", "retry_at": None}
FIRST = {"id": 4, "file": "/samples/first"}
SECOND = {"id": 7, "file": "/samples/second"}
WHY = {"stage": "index", "reason": "lacks a gram"}


DIFF = {"new_matches": 0, "new": [], "gone": [], "webhooks": []}
QUALITY = {
    "index": {"text": "Weak"},
    "goodware": {
        "text": "False positives: 1",
        "complete": True,
        "matched": 1,
        "hits": [{"path": "/samples/first", "sha256": "ab", "rules": ["r"]}],
    },
    "family": {"text": "Recall: at least 1", "complete": False, "job": "j"},
}


def api(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    assert request.headers["Authorization"] == "Bearer token"
    if path == "/mquery/api/query":
        assert request.method == "POST"
        assert json.loads(request.content) == {
            "method": "query",
            "raw_yara": RULE,
            "files_limit": 12,
            "reference": "ticket",
            "required_plugins": ["archive"],
            "force_slow_queries": True,
            "full_run": True,
        }
        return httpx.Response(200, json={"query_hash": "hunt", "warnings": []})
    if path == "/mquery/api/job/hunt":
        if request.method == "DELETE":
            return httpx.Response(200, json={"status": "ok"})
        assert request.method == "GET"
        return httpx.Response(200, json=JOB)
    if path == "/mquery/api/job/hunt/live":
        assert request.method == "POST"
        assert json.loads(request.content) in (
            {"live": True, "webhook": "https://hook.test/"},
            {"live": False},
        )
        return httpx.Response(200, json={"status": "ok"})
    if path == "/mquery/api/job/hunt/explain":
        assert dict(request.url.params) == {"file": "/samples/a b"}
        return httpx.Response(200, json=WHY)
    if path == "/mquery/api/job/hunt/diff":
        assert dict(request.url.params) == {"limit": "100"}
        return httpx.Response(200, json=DIFF)
    if path == "/mquery/api/matches/hunt":
        assert request.method == "GET"
        params = dict(request.url.params)
        assert params.pop("limit") == "1"
        after = params.pop("after", None)
        assert not params
        matches, cursor = {
            None: ([FIRST], 4),
            "4": ([SECOND], 7),
            "7": ([], None),
        }[after]
        return httpx.Response(
            200, json={"job": JOB, "matches": matches, "next_cursor": cursor}
        )
    if path == "/mquery/api/download":
        assert request.method == "GET"
        assert dict(request.url.params) == {"job_id": "hunt", "match_id": "7"}
        return httpx.Response(200, content=b"sample\x00")
    if path == "/mquery/api/livehunt/rules":
        rule = {"id": 1, "name": "watch", "raw_yara": RULE, "enabled": False}
        if request.method == "POST":
            assert json.loads(request.content) == {
                key: rule[key] for key in ("name", "raw_yara", "enabled")
            }
            return httpx.Response(
                200, json={"rule": rule, "ruleset_version": 1}
            )
        assert request.method == "GET"
        return httpx.Response(
            200, json={"rules": [rule], "ruleset_version": 1, "cursors": []}
        )
    if path == "/mquery/api/livehunt/rules/1":
        assert request.method == "DELETE"
        return httpx.Response(200, json={"status": "ok"})
    if path == "/mquery/api/yara/quality":
        assert json.loads(request.content) == {
            "raw_yara": RULE,
            "family_group": "fam",
        }
        assert request.extensions["timeout"]["read"] is None  # The server's.
        return httpx.Response(200, json=QUALITY)
    assert path == "/mquery/api/health"
    assert request.method == "GET"
    return httpx.Response(200, text="ok\n")


def test_sync_client():
    with Client(
        "https://example.test/mquery",
        token="token",
        transport=httpx.MockTransport(api),
    ) as client:
        job_id = client.submit(
            RULE,
            options={
                "files_limit": 12,
                "reference": "ticket",
                "required_plugins": ["archive"],
                "force_slow_queries": True,
                "full_run": True,
            },
        )
        assert job_id == "hunt"
        assert client.wait(job_id) == JOB
        assert list(client.matches(job_id, page_size=1)) == [FIRST, SECOND]
        assert client.download(job_id, 7) == b"sample\x00"
        assert client.explain(job_id, "/samples/a b") == WHY
        client.cancel(job_id)
        client.keep_live(job_id, webhook="https://hook.test/")
        assert client.diff(job_id) == DIFF
        rule = client.live_add(RULE, name="watch", enabled=False)
        assert client.live_list()["rules"] == [rule]
        client.live_remove(rule["id"])
        assert client.check(RULE, family_group="fam") == QUALITY
        assert client.health()


def test_async_client():
    async def run():
        async with AsyncClient(
            "https://example.test/mquery",
            token="token",
            transport=httpx.MockTransport(api),
        ) as client:
            job_id = await client.submit(
                RULE,
                options={
                    "files_limit": 12,
                    "reference": "ticket",
                    "required_plugins": ["archive"],
                    "force_slow_queries": True,
                    "full_run": True,
                },
            )
            assert job_id == "hunt"
            assert await client.wait(job_id) == JOB
            assert [m async for m in client.matches(job_id, page_size=1)] == [
                FIRST,
                SECOND,
            ]
            assert await client.download(job_id, 7) == b"sample\x00"
            assert await client.explain(job_id, "/samples/a b") == WHY
            await client.cancel(job_id)
            await client.keep_live(job_id, False)
            assert await client.diff(job_id) == DIFF
            rule = await client.live_add(RULE, name="watch", enabled=False)
            assert (await client.live_list())["rules"] == [rule]
            await client.live_remove(rule["id"])
            assert await client.check(RULE, family_group="fam") == QUALITY
            assert await client.health()

    asyncio.run(run())


@pytest.mark.parametrize("use_async", [False, True])
def test_matches_grow_pages_only_on_demand(use_async):
    limits = []
    rows = [{"id": i} for i in (4, 7, 9, 10, 14)]

    def handle(request):
        params = request.url.params
        i = len(limits)
        assert params.get("after") == (str(rows[i - 1]["id"]) if i else None)
        limits.append(int(params["limit"]))
        cursor = rows[i]["id"] if i + 1 < len(rows) else None
        return httpx.Response(
            200, json={"matches": [rows[i]], "next_cursor": cursor}
        )

    async def read_async(kwargs):
        async with AsyncClient(
            "https://example.test", transport=transport
        ) as client:
            stream = client.matches("hunt", **kwargs)
            assert await anext(stream) == rows[0]
            assert limits == [100]
            assert [m async for m in stream] == rows[1:]

    for kwargs in ({}, {"page_size": 100}):
        limits.clear()
        transport = httpx.MockTransport(handle)
        if use_async:
            asyncio.run(read_async(kwargs))
        else:
            with Client("https://example.test", transport=transport) as client:
                stream = client.matches("hunt", **kwargs)
                assert next(stream) == rows[0]
                assert limits == [100]
                assert list(stream) == rows[1:]
        assert limits == ([100] * 5 if kwargs else [100] + [1000] * 4)


def test_wait_retries_scheduled_incomplete_and_stops_on_final_incomplete(
    monkeypatch,
):
    replies = iter(
        [
            dict(JOB, status="processing"),
            dict(JOB, status="incomplete", retry_at=1),
            dict(JOB, status="processing"),
            dict(JOB, status="incomplete"),
        ]
    )
    sleeps = []
    monkeypatch.setattr(sdk, "sleep", sleeps.append)
    transport = httpx.MockTransport(
        lambda _: httpx.Response(200, json=next(replies))
    )
    with Client("https://example.test", transport=transport) as client:
        assert client.wait("hunt")["status"] == "incomplete"
    assert sleeps == [0.25, 0.5, 1.0]


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize(
    "files,finish,timeout", [(5, 0.04, 0.1), (400, 0.12, 0.2)]
)
def test_wait_catches_a_small_search_before_a_short_deadline(
    monkeypatch, asynchronous, files, finish, timeout
):
    now = 0.0

    def sleep(delay):
        nonlocal now
        now += delay

    async def pause(delay):
        sleep(delay)

    def handle(request):
        job = (
            JOB
            if now >= finish
            else dict(JOB, status="processing", total_files=files)
        )
        return httpx.Response(200, json=job)

    monkeypatch.setattr(sdk, "monotonic", lambda: now)
    monkeypatch.setattr(sdk, "sleep", sleep)
    monkeypatch.setattr(sdk, "async_sleep", pause)
    transport = httpx.MockTransport(handle)

    async def run():
        async with AsyncClient(
            "https://example.test", transport=transport
        ) as client:
            return await client.wait("hunt", timeout=timeout)

    if asynchronous:
        assert asyncio.run(run()) == JOB
    else:
        with Client("https://example.test", transport=transport) as client:
            assert client.wait("hunt", timeout=timeout) == JOB
    assert finish <= now < timeout


def test_async_wait_timeout_does_not_poll_after_deadline(monkeypatch):
    now = 10.0
    sleeps = []
    requests = []

    async def sleep(delay):
        nonlocal now
        now += delay
        sleeps.append(delay)

    def handle(request):
        requests.append(request)
        return httpx.Response(200, json=dict(JOB, status="new"))

    async def run():
        async with AsyncClient(
            "https://example.test", transport=httpx.MockTransport(handle)
        ) as client:
            with pytest.raises(WaitTimeout, match="hunt"):
                await client.wait("hunt", timeout=0.5)

    monkeypatch.setattr(sdk, "monotonic", lambda: now)
    monkeypatch.setattr(sdk, "async_sleep", sleep)
    asyncio.run(run())
    assert sleeps == [0.25, 0.25]
    assert len(requests) == 2


@pytest.mark.parametrize(
    "status, args, code",
    [
        ("done", ["--wait"], 0),
        ("incomplete", ["--wait"], 2),
        ("cancelled", ["--wait"], 2),
        ("new", [], 0),
        ("new", ["--wait", "--timeout", "0"], 2),
    ],
)
def test_cli_hunt(tmp_path, monkeypatch, capsys, status, args, code):
    rule_path = tmp_path / "rule.yar"
    rule_path.write_text(RULE, encoding="utf-8")

    def handle(request):
        if request.method == "POST":
            assert json.loads(request.content)["raw_yara"] == RULE
            return httpx.Response(200, json={"query_hash": "hunt"})
        assert "--wait" in args
        assert request.url.path == "/api/job/hunt"
        return httpx.Response(200, json=dict(JOB, status=status))

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    assert cli.main(["hunt", str(rule_path), "--json", *args]) == code
    assert json.loads(capsys.readouterr().out)["id"] == "hunt"


def test_cli_quick(monkeypatch, capsys):
    def handle(request):
        body = json.loads(request.content)
        if request.url.path == "/api/quick":
            assert body == {
                "kind": "text",
                "value": "needle",
                "ascii": False,
                "wide": True,
                "nocase": False,
            }
            return httpx.Response(200, json={"rule": RULE})
        assert body["raw_yara"] == RULE
        return httpx.Response(200, json={"query_hash": "hunt"})

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    assert cli.main(["quick", "text", "needle", "--wide"]) == 0
    assert capsys.readouterr().out == "hunt\n"


def test_cli_hunt_timeout_keeps_the_job_error(tmp_path, monkeypatch, capsys):
    rule_path = tmp_path / "rule.yar"
    rule_path.write_text(RULE, encoding="utf-8")
    job = dict(JOB, status="processing", error="agent offline")

    def handle(request):
        if request.method == "POST":
            return httpx.Response(200, json={"query_hash": "hunt"})
        return httpx.Response(200, json=job)

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    args = ["hunt", str(rule_path), "--json", "--wait", "--timeout", "0"]
    assert cli.main(args) == 2
    assert json.loads(capsys.readouterr().out)["error"] == "agent offline"


def test_cli_reports_api_error(tmp_path, monkeypatch, capsys):
    rule_path = tmp_path / "rule.yar"
    rule_path.write_text("bad rule", encoding="utf-8")
    transport = httpx.MockTransport(
        lambda _: httpx.Response(400, json={"detail": "Invalid rule."})
    )
    monkeypatch.setattr(cli, "Client", partial(Client, transport=transport))
    assert cli.main(["hunt", str(rule_path), "--json"]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "Invalid rule." in output.err


def test_health_reports_database_unavailable():
    transport = httpx.MockTransport(lambda _: httpx.Response(503))
    with Client("https://example.test", transport=transport) as client:
        assert not client.health()


@pytest.mark.parametrize("status, code", [("done", 0), ("processing", 2)])
def test_cli_matches_prints_json_lines(monkeypatch, capsys, status, code):
    job = dict(JOB, status=status)

    def handle(request):
        if request.url.path == "/api/job/hunt":
            return httpx.Response(200, json=job)
        assert request.url.path == "/api/matches/hunt"
        return httpx.Response(
            200,
            json={"job": job, "matches": [FIRST, SECOND], "next_cursor": None},
        )

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    assert cli.main(["matches", "hunt"]) == code
    assert [
        json.loads(line) for line in capsys.readouterr().out.splitlines()
    ] == [
        FIRST,
        SECOND,
    ]


@pytest.mark.parametrize("sent, code", [(b"sample", 0), (b"other", 1)])
def test_cli_matches_saves_only_the_right_bytes(
    tmp_path, monkeypatch, capsys, sent, code
):
    sha256 = hashlib.sha256(b"sample").hexdigest()
    match = dict(FIRST, meta={"sha256": {"display_text": sha256}})
    copy = dict(match, id=7)

    def handle(request):
        if request.url.path == "/api/job/hunt":
            return httpx.Response(200, json=JOB)
        if request.url.path == "/api/download":
            # Never asked for the second match with the same content.
            assert dict(request.url.params) == {
                "job_id": "hunt",
                "match_id": "4",
            }
            return httpx.Response(200, content=sent)
        return httpx.Response(
            200,
            json={"job": JOB, "matches": [match, copy], "next_cursor": None},
        )

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    saved = tmp_path / "new" / "samples"
    if not code:
        # A half-written file of the same name is replaced.
        saved.mkdir(parents=True)
        (saved / sha256).write_bytes(b"sam")
    assert cli.main(["matches", "hunt", "--save", str(saved)]) == code
    assert {f.name: f.read_bytes() for f in saved.iterdir()} == (
        {} if code else {sha256: b"sample"}
    )
    assert ("changed" in capsys.readouterr().err) == bool(code)


@pytest.mark.parametrize("wait, code", [(False, 2), (True, 0)])
def test_cli_matches_of_a_hunt_that_ends_meanwhile(
    monkeypatch, capsys, wait, code
):
    """Matches stored after the last page was read must not be lost
    behind an exit code of 0."""
    monkeypatch.setattr(sdk, "sleep", lambda _: None)
    statuses = iter(["processing", "done", "done"])
    status = "new"

    def handle(request):
        nonlocal status
        if request.url.path == "/api/job/hunt":
            status = next(statuses)
            return httpx.Response(200, json=dict(JOB, status=status))
        matches = [FIRST, SECOND] if status == "done" else [FIRST]
        return httpx.Response(
            200, json={"job": JOB, "matches": matches, "next_cursor": None}
        )

    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    flags = ["--wait"] if wait else []
    assert cli.main(["matches", "hunt", *flags]) == code
    assert len(capsys.readouterr().out.splitlines()) == (2 if wait else 1)


def test_cli_interrupt_exits_130_without_traceback(monkeypatch, capsys):
    def interrupted(_request):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        cli,
        "Client",
        partial(Client, transport=httpx.MockTransport(interrupted)),
    )
    assert cli.main(["matches", "hunt"]) == 130
    assert "Traceback" not in capsys.readouterr().err


def test_cli_live_add_and_list(tmp_path, monkeypatch, capsys):
    rule_path = tmp_path / "watch.yar"
    rule_path.write_text(RULE, encoding="utf-8")
    rule = {"name": "watch", "raw_yara": RULE, "enabled": True}
    saved = dict(rule, id=1)
    listing = {
        "rules": [saved],
        "ruleset_version": 1,
        "cursors": [],
    }

    def handle(request):
        assert request.url.path == "/mquery/api/livehunt/rules"
        assert request.headers["Authorization"] == "Bearer cli-token"
        if request.method == "POST":
            assert json.loads(request.content) == rule
            return httpx.Response(200, json={"rule": saved})
        assert request.method == "GET"
        return httpx.Response(200, json=listing)

    monkeypatch.setenv("MQUERY_URL", "https://example.test/mquery")
    monkeypatch.setenv("MQUERY_TOKEN", "cli-token")
    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    assert cli.main(["live", "add", str(rule_path)]) == 0
    assert capsys.readouterr().out == "1\n"
    assert cli.main(["live", "ls"]) == 0
    assert json.loads(capsys.readouterr().out) == listing


def test_cli_check_prints_its_lines(tmp_path, monkeypatch, capsys):
    rule_path = tmp_path / "rule.yar"
    rule_path.write_text(RULE, encoding="utf-8")
    monkeypatch.setenv("MQUERY_URL", "https://example.test/mquery")
    monkeypatch.setenv("MQUERY_TOKEN", "token")
    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(api))
    )
    # An incomplete check exits 2, as an unfinished hunt does.
    assert cli.main(["check", str(rule_path), "--family", "fam"]) == 2
    assert capsys.readouterr().out == (
        "Weak\nFalse positives: 1\nRecall: at least 1\n"
        "Why a file was missed: mquery why j FILE\n"
    )
    assert cli.main(["check", str(rule_path), "--family=fam", "--json"]) == 2
    assert json.loads(capsys.readouterr().out) == QUALITY
    args = ["check", str(rule_path), "--family=fam", "--fail-on-hits"]
    assert cli.main(args) == 1


def test_cli_live_keep_and_diff(monkeypatch, capsys):
    monkeypatch.setenv("MQUERY_URL", "https://example.test/mquery")
    monkeypatch.setenv("MQUERY_TOKEN", "token")
    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(api))
    )
    webhook = ["--webhook", "https://hook.test/"]
    assert cli.main(["live", "keep", "hunt", *webhook]) == 0
    assert cli.main(["live", "keep", "hunt", "--off"]) == 0
    capsys.readouterr()
    assert cli.main(["live", "diff", "hunt"]) == 0
    assert json.loads(capsys.readouterr().out) == DIFF


def test_cli_why(monkeypatch, capsys):
    monkeypatch.setenv("MQUERY_URL", "https://example.test/mquery")
    monkeypatch.setenv("MQUERY_TOKEN", "token")
    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(api))
    )
    assert cli.main(["why", "hunt", "/samples/a b"]) == 0
    assert json.loads(capsys.readouterr().out) == WHY


def test_cli_usage_error_exits_one(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["hunt"])
    assert exc.value.code == 1
    assert "rule" in capsys.readouterr().err


def workbench(request: httpx.Request) -> httpx.Response:
    params = dict(request.url.params)
    if request.url.path == "/api/export/hunt":
        assert params == {"format": "stix", "type": "pe"}
        return httpx.Response(200, content=b'{"type": "bundle"}')
    if request.url.path == "/api/facets/hunt":
        assert params == {"tag": "seen"}
        return httpx.Response(200, json={"total": 1})
    assert request.url.path == "/api/tags/hunt"
    body = {"rule": "r", "name": "seen", "ids": [4], "remove": True}
    assert json.loads(request.content) == body
    return httpx.Response(200, json={"changed": 1})


def test_facets_and_tags():
    transport = httpx.MockTransport(workbench)
    with Client("https://example.test", transport=transport) as c:
        assert c.facets("hunt", {"tag": "seen"}) == {"total": 1}
        tag = c.tag("hunt", "seen", ids=[4], remove=True, keep={"rule": "r"})
        assert tag == {"changed": 1}


def test_cli_export(monkeypatch, capsysbinary):
    transport = httpx.MockTransport(workbench)
    monkeypatch.setenv("MQUERY_URL", "https://example.test")
    monkeypatch.setattr(cli, "Client", partial(Client, transport=transport))
    assert (
        cli.main(["export", "hunt", "--format", "stix", "--keep", "type=pe"])
        == 0
    )
    assert capsysbinary.readouterr().out == b'{"type": "bundle"}'
    missing = httpx.MockTransport(
        lambda _: httpx.Response(404, json={"detail": "Job not found"})
    )
    monkeypatch.setattr(cli, "Client", partial(Client, transport=missing))
    assert cli.main(["export", "gone"]) == 1
    assert b"Job not found" in capsysbinary.readouterr().err


def test_cli_library(monkeypatch, capsys, tmp_path):
    """Import takes a rule file, or the rule files of a directory by their
    paths, not through links, and waits as long as the server takes; the
    other commands map to their routes."""
    rules = tmp_path / "rules"
    (rules / "win").mkdir(parents=True)
    (rules / "win" / "a.yar").write_text(RULE)
    (rules / "notes.txt").write_text("not a rule")
    (tmp_path / "secret.yar").write_text("secret")
    (rules / "leak.yar").symlink_to(tmp_path / "secret.yar")
    seen = []

    def handle(request):
        body = json.loads(request.content) if request.content else None
        waits = request.extensions["timeout"]["read"]
        seen.append((request.method, request.url.path, body, waits))
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setenv("MQUERY_URL", "https://example.test")
    monkeypatch.setattr(
        cli, "Client", partial(Client, transport=httpx.MockTransport(handle))
    )
    for args in (
        ["import", str(rules), "--tag", "apt"],
        ["import", str(rules / "win" / "a.yar")],
        ["ls"],
        ["log", "3"],
        ["sync", "2"],
        ["rm-source", "2"],
    ):
        assert cli.main(["library", *args]) == 0
    imported = {"rules": {"win/a.yar": RULE}, "tags": ["apt"]}
    assert [s[:3] for s in seen] == [
        ("POST", "/api/library/import", imported),
        ("POST", "/api/library/import", {"rules": {"a": RULE}, "tags": None}),
        ("GET", "/api/library", None),
        ("GET", "/api/library/3/log", None),
        ("POST", "/api/library/sources/2/sync", {}),
        ("DELETE", "/api/library/sources/2", None),
    ]
    assert [s[3] for s in seen[:3]] == [None, None, 30.0]
    assert capsys.readouterr().out.count('"ok"') == 4  # Not sync, rm-source.
