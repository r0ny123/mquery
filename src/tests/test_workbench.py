"""Facets, tags and exports of a search's matches, on Postgres."""

import csv
import hashlib
import io
import json
import socket
import threading
import time
from types import SimpleNamespace
import zipfile

import httpx
import pytest
import uvicorn
from mquery_client import Client
from sqlalchemy import event, text

from .. import app, scanworker, workbench
from ..lib import yarax
from ..models.job import Job
from ..workbench import MatchFilter, TagRequest, as_csv
from .conftest import rows_read
from .test_completion import REAL_SCAN, hunt  # noqa: F401

RULE = 'rule hit { strings: $a = "candidate" condition: $a }'


PE = b"MZ".ljust(0x3C, b"\0") + b"\x40\0\0\0PE\0\0"


def test_file_types_and_csv_cells():
    assert [
        yarax.file_type(data)
        for data in (
            PE,
            b"MZ is not enough",
            b"MZ".ljust(0x3C, b"\0") + b"\0\x20\0\0",  # past the header
            b"\xca\xfe\xba\xbe\0\0\0\x02",  # a fat Mach-O, 2 archs
            b"\xca\xfe\xba\xbe\0\0\0\x34",  # a Java 8 class
            b"\x7fELF",
            b"",
        )
    ] == ["pe", "other", "unknown", "macho", "java", "elf", "other"]
    row = dict(id=1, sha256="=1", file="@a", size=None, file_type="-x")
    (_, line) = as_csv(Job(), [[dict(row, rules=["r"], tags=[])]])
    assert line == "1,'=1,'@a,,'-x,r,\r\n"


@pytest.fixture
def client(hunt):  # noqa: F811
    """A client of the app, behind a real uvicorn server."""
    listening = socket.create_server(("127.0.0.1", 0))
    config = uvicorn.Config(app.app, lifespan="off", log_level="critical")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, args=([listening],))
    thread.start()
    while not server.started:
        time.sleep(0.01)
    with Client("http://%s:%d" % listening.getsockname()) as client:
        yield client
    server.should_exit = True
    thread.join()
    hunt.db.exports.dispose()


def export(client, job_id, format, **keep):
    return b"".join(client.export(job_id, format, keep)).decode()


def test_zip_stream_groups_small_files_after_the_first(tmp_path, monkeypatch):
    entries = []
    for i in range(96):
        path = tmp_path / str(i)
        data = bytes([i]) * 1024
        path.write_bytes(data)
        entries.append((hashlib.sha256(data).hexdigest(), str(path)))

    seen = []

    def include(path):
        seen.append(path)
        return path

    monkeypatch.setattr(app.db, "stored_sources", lambda paths: {})
    monkeypatch.setattr(
        app, "PluginManager", lambda *args: SimpleNamespace(filter=include)
    )
    stream = iter(app.zip_files(entries))
    first = next(stream)
    assert first.startswith(b"PK") and seen == [entries[0][1]]
    rest = list(stream)
    assert 1 < len(rest) < 5
    with zipfile.ZipFile(io.BytesIO(first + b"".join(rest))) as archive:
        assert archive.namelist() == [name for name, _ in entries]
        for i, name in enumerate(archive.namelist()):
            assert archive.read(name) == bytes([i]) * 1024


def test_zip_targets_skip_full_metadata(hunt):  # noqa: F811
    hunt.files("a", 3)
    job_id = hunt.submit()
    hunt.drain()
    rows = hunt.db.get_job_matches(job_id).matches
    expected = [(m["meta"]["sha256"]["display_text"], m["file"]) for m in rows]
    assert len(expected) == 3
    columns = []

    def capture(conn, cursor, *args):
        if cursor.description:
            columns.extend(field.name for field in cursor.description)

    event.listen(hunt.db.engine, "after_cursor_execute", capture)
    try:
        assert hunt.db.get_job_download_targets(job_id) == expected
    finally:
        event.remove(hunt.db.engine, "after_cursor_execute", capture)
    assert "file" in columns and "meta" not in columns


def test_hash_download_skips_full_results(hunt, client, monkeypatch):  # noqa: F811
    hunt.files("a", 3)
    job_id = hunt.submit()
    url = f"/api/download/hashes/{job_id}"
    assert client._http.get(url).content == b"\n"
    hunt.drain()
    rows = hunt.db.get_job_matches(job_id).matches
    hashes = [row["meta"]["sha256"]["display_text"] for row in rows]
    assert len(hashes) == 3
    monkeypatch.setattr(hunt.db, "get_job_matches", lambda *_: pytest.fail())
    assert client._http.get(url).text == "\n".join(hashes) + "\n"


@pytest.mark.parametrize(
    "path",
    [
        "job/{}",
        "matches/{}?limit=1",
        "download/hashes/{}",
        "download/files/{}",
    ],
)
def test_unknown_and_removed_jobs_return_404(hunt, client, path):  # noqa: F811
    hunt.files("a", 1)
    job_id = hunt.submit()
    hunt.drain()
    assert client._http.get("/api/" + path.format(job_id)).status_code == 200
    hunt.db.remove_query(job_id)
    for missing in (job_id, "UNKNOWN"):
        response = client._http.get("/api/" + path.format(missing))
        assert response.status_code == 404
        assert response.json() == {"detail": "Job not found"}


def test_facet_counts_read_one_row_per_type(hunt):  # noqa: F811
    hunt.files("a", 5)
    job_id = hunt.submit()
    hunt.drain()
    job = hunt.db.get_job(job_id)
    matches = hunt.db.get_job_matches(job_id).matches
    with hunt.db.engine.begin() as conn:
        for match, size in zip(
            matches, (65535, 65536, 1048576, 16777216, None), strict=True
        ):
            conn.execute(
                text("UPDATE catalogfile SET size = :size WHERE id = :id"),
                dict(size=size, id=match["catalog_file_id"]),
            )

    counts = []

    def capture(conn, cursor, *args):
        counts.append(cursor.rowcount)

    with hunt.db.session() as session:
        event.listen(session.connection(), "after_cursor_execute", capture)
        facets = workbench.facets(session, job, MatchFilter())
    assert facets["total"] == 5
    assert facets["size"] == dict.fromkeys(workbench.SIZES, 1)
    assert list(facets["type"].values()) == [5]
    assert counts[0] == 1
    filtered = app.match_facets(job_id, MatchFilter(size="64K-1M"))
    assert filtered["size"] == {"64K-1M": 1}
    assert filtered["total"] == 1


def test_facets_tags_and_exports(hunt, client, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(scanworker, "scan", REAL_SCAN)
    for name, data in [
        ("pe", PE + b" candidate"),
        ("elf", b"\x7fELF candidate" + b"\0" * 70_000),
        ("text", b"candidate"),
        ("miss", b"nothing"),
    ]:
        (tmp_path / name).write_bytes(data)
        hunt.datasets["a"].append(str(tmp_path / name))
    job_id = hunt.submit(RULE)
    hunt.drain()

    facets = app.match_facets(job_id, MatchFilter())
    assert facets == {
        "total": 3,
        "size": {"<64K": 2, "64K-1M": 1},
        "type": {"elf": 1, "other": 1, "pe": 1},
        "rule": {"hit": 3},
        "tag": {},
    }
    with hunt.db.session() as session:
        direct = session.execute(
            text(
                "SELECT m.meta #>> '{file_type,display_text}', count(*)"
                " FROM match m JOIN job j ON j.internal_id = m.job_id"
                " WHERE j.id = :job GROUP BY 1"
            ),
            {"job": job_id},
        ).all()
    assert dict(direct) == facets["type"]

    (pe,) = app.matches(job_id, 0, 10, None, MatchFilter(type="pe")).matches
    assert pe["file"].endswith("/pe") and pe["tags"] == []
    tag = TagRequest(name="triaged", ids=[pe["id"]])
    assert tag_matches(job_id, tag) == {"changed": 1}
    assert tag_matches(job_id, tag) == {"changed": 0}
    big = TagRequest(name="big", size="64K-1M")
    assert tag_matches(job_id, big)["changed"] == 1
    tagged = app.matches(job_id, 0, 10, None, MatchFilter(tag="triaged"))
    assert [m["tags"] for m in tagged.matches] == [["triaged"]]
    assert app.match_facets(job_id, MatchFilter(tag="big"))["tag"] == {
        "big": 1
    }

    # The tag is on the file: another search's match of it shows it.
    again = hunt.submit(RULE + " ")
    hunt.drain()
    assert app.match_facets(again, MatchFilter())["tag"] == {
        "big": 1,
        "triaged": 1,
    }

    rows = list(csv.DictReader(io.StringIO(export(client, job_id, "csv"))))
    listed = app.matches(job_id, 0, 10, None).matches
    assert [(r["id"], r["file"], r["sha256"], r["tags"]) for r in rows] == [
        (
            str(m["id"]),
            m["file"],
            m["meta"]["sha256"]["display_text"],
            ";".join(m["tags"]),
        )
        for m in listed
    ]
    lines = export(
        client, job_id, "jsonl", type="elf", rule="hit"
    ).splitlines()
    assert [json.loads(line)["size"] for line in lines] == [70_014]

    bundle = json.loads(export(client, job_id, "stix"))
    assert json.loads(export(client, job_id, "stix")) == bundle  # Ids stay.
    kinds = [o["type"] for o in bundle["objects"]]
    assert kinds == ["indicator"] + ["file", "relationship"] * 3
    assert bundle["objects"][0]["pattern"] == RULE
    event = json.loads(export(client, job_id, "misp", tag="triaged"))["Event"]
    assert event["Attribute"][0]["value"] == RULE
    (obj,) = event["Object"]
    assert obj["Attribute"][0]["value"] == pe["meta"]["sha256"]["display_text"]

    # Like a download, an export leaves out what the filter plugins hide.
    # A plugin failing on a file costs that file only.
    def hide(path):
        if path.endswith("/elf"):
            raise RuntimeError("cannot fetch")
        return None if path.endswith("/pe") else path

    plugins = SimpleNamespace(filter=hide, cleanup=lambda: None)
    monkeypatch.setattr(app, "PluginManager", lambda *args: plugins)
    (line,) = export(client, job_id, "jsonl").splitlines()
    assert json.loads(line)["file"].endswith("/text")

    untag = TagRequest(name="triaged", remove=True)
    # Only who set a tag takes it off.
    with hunt.db.session() as session:
        job = hunt.db.get_job(job_id)
        assert workbench.set_tag(session, job, untag, "eve") == 0
    assert tag_matches(job_id, untag) == {"changed": 1}
    # Only the search's author (or an admin) tags its matches.
    eve = app.User({"preferred_username": "eve"})
    monkeypatch.setattr(app, "get_user_roles", lambda user: [])
    with pytest.raises(app.HTTPException) as refused:
        app.tag_matches(job_id, untag, eve)
    assert refused.value.status_code == 400


def tag_matches(job_id, request):
    return app.tag_matches(job_id, request, app.User(None))


def test_stalled_exports_hold_their_own_connections(
    hunt,  # noqa: F811
    client,
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(scanworker, "scan", REAL_SCAN)
    (tmp_path / "a").write_bytes(b"candidate")
    hunt.datasets["a"].append(str(tmp_path / "a"))
    job_id = hunt.submit(RULE)
    hunt.drain()
    go = threading.Event()

    def stalled(job, batches):  # A client that stopped reading.
        yield "started\n"
        go.wait(30)
        raise RuntimeError("the database went away")

    monkeypatch.setitem(workbench.FORMATS, "jsonl", (stalled, "text/plain"))
    try:
        streams = [client.export(job_id, "jsonl") for _ in range(2)]
        assert [next(s) for s in streams] == [b"started\n"] * 2
        with pytest.raises(httpx.HTTPStatusError, match="429"):
            next(client.export(job_id, "jsonl"))
        # Exports take none of the app's connections.
        assert client.match_page(job_id, limit=1)["matches"]
        assert hunt.db.engine.pool.checkedout() == 0
    finally:
        go.set()
    # A response cut short does not look complete.
    for stream in streams:
        with pytest.raises(httpx.RemoteProtocolError):
            list(stream)


def test_a_page_reads_no_matches_of_other_searches(hunt, tmp_path):  # noqa: F811
    """However many came before, and whatever Postgres knows of them."""
    (tmp_path / "a").write_bytes(b"")
    hunt.datasets["a"].append(str(tmp_path / "a"))
    db, jobs = hunt.db, [hunt.submit(f"{RULE} // {n}") for n in range(3)]
    with db.engine.begin() as conn:
        for job_id in jobs[-1:] + jobs[:-1]:
            conn.execute(
                text(
                    "INSERT INTO match (job_id, file, context, matches)"
                    " SELECT internal_id, CAST('f' || n AS bytea), '{}',"
                    " ARRAY[repeat('r', 1000)]"
                    " FROM job, generate_series(1, 2000) AS n WHERE id = :id"
                ),
                {"id": job_id},
            )
    # The index alone can identify the page once these rows are all visible.
    with db.engine.connect().execution_options(
        isolation_level="AUTOCOMMIT"
    ) as conn:
        conn.execute(text("VACUUM ANALYZE match"))
    for job_id in jobs:
        with rows_read(db.engine) as read:
            page = db.get_job_matches(job_id, limit=50)
            after = db.get_job_matches(
                job_id, limit=50, after=page.next_cursor
            )
        files = [m["file"] for m in page.matches + after.matches]
        assert files == [f"f{n}" for n in range(1, 101)]
        assert read["match"] < 200
        with rows_read(db.engine) as read:
            last = db.get_job_matches(job_id, offset=1950, limit=50)
        assert [m["file"] for m in last.matches] == [
            f"f{n}" for n in range(1951, 2001)
        ]
        assert read["match"] < 200


def test_explain_finds_one_old_match_by_path(hunt):  # noqa: F811
    from .. import explain

    hunt.files("a", 1)
    db, job_id = hunt.db, hunt.submit()
    with db.engine.begin() as c:
        c.execute(
            text(
                "DROP INDEX IF EXISTS ix_match_file;"
                " INSERT INTO catalogfile(id,agent_group,path)"
                " VALUES (5000,'default','old2000');"
                " INSERT INTO match(job_id,file,context)"
                " SELECT internal_id, CAST('old'||n AS bytea), '{}'"
                " FROM job, generate_series(1,2000) n; ANALYZE match"
            )
        )
    job = db.get_job(job_id)
    pins = {"default": SimpleNamespace(tail_watermark=5000)}
    with rows_read(db.engine) as reads, db.session() as session:
        row, matched = explain._row(session, job, job, pins, "5000")
        assert matched and row.id == 5000
    assert reads["match"] < 20
