"""End-to-end tests for the whole infrastructure."""

import json
import logging
import string
import time
import zmq  # type: ignore
import pytest  # type: ignore
import requests
import random
import os

from ..lib.ursadb import UrsaDb  # noqa


@pytest.mark.timeout(30)
def test_query_with_no_indexes():
    log = logging.getLogger()

    test_yara = """
        rule exception {
            strings:
                $check = "Exception"
            condition:
                any of them
        }
        """

    res = request_query(log, test_yara)
    job_status = res.json()["job"]["status"]
    assert job_status == "done"

    matches = res.json()["matches"]
    assert len(matches) == 0


@pytest.mark.timeout(30)
def test_query_zero_results(add_files_to_index):
    log = logging.getLogger()

    files_to_detect = add_files_to_index["files_to_detect"]
    add_files_to_index["clue_words"]

    yara_tests = []
    for i in files_to_detect[10:]:
        test_yara = """
    rule nymaim {{
        strings:
            $check = "{0}"
        condition:
            any of them
    }}
    """.format(i)
        yara_tests.append(test_yara)

    for i in yara_tests:
        res = request_query(log, i)

        m = res.json()["matches"]
        assert len(m) == 0


@pytest.mark.timeout(30)
def test_query_one_results(add_files_to_index):
    log = logging.getLogger()

    files_to_detect = add_files_to_index["files_to_detect"]
    clue_words = add_files_to_index["clue_words"]

    yara_tests = []
    without_single_clue_words = set(files_to_detect) - set(clue_words)

    for i in without_single_clue_words:
        test_yara = """
    rule nymaim {{
        strings:
            $check = "{0}"
        condition:
            any of them
    }}
    """.format(i)
        yara_tests.append(test_yara)

    for i in yara_tests:
        res = request_query(log, i)

        m = res.json()["matches"]
        assert len(m) == 1
        with open(m[0]["file"], "r") as file:
            text = file.read()
        assert text in files_to_detect


@pytest.mark.timeout(30)
def test_query_two_results(add_files_to_index):
    log = logging.getLogger()

    files_to_detect = add_files_to_index["files_to_detect"]
    clue_words = add_files_to_index["clue_words"]

    yara_tests = []
    for i in clue_words:
        test_yara = """
    rule nymaim {{
        strings:
            $check = "{0}"
        condition:
            any of them
    }}
    """.format(i)
        yara_tests.append(test_yara)

    for i in yara_tests:
        res = request_query(log, i)

        m = res.json()["matches"]
        assert len(m) == 2
        with open(m[0]["file"], "r") as file:
            text1 = file.read()
        with open(m[1]["file"], "r") as file:
            text2 = file.read()
        assert text1 and text2 in files_to_detect


@pytest.mark.timeout(30)
def test_query_with_taints(add_files_to_index):
    log = logging.getLogger()

    # a bit hacky, but this calls for a whole test framework otherwise
    db = UrsaDb("tcp://ursadb:9281")

    random_taint = os.urandom(8).hex()
    for dataset_id in db.datasets().keys():
        out = db.execute_command(
            f'dataset "{dataset_id}" taint "{random_taint}";'
        )
        log.info("taint result: %s", out)

    files_to_detect = add_files_to_index["files_to_detect"]
    clue_words = add_files_to_index["clue_words"]

    yara_tests = []
    without_single_clue_words = set(files_to_detect) - set(clue_words)

    for i in without_single_clue_words:
        test_yara = """
    rule nymaim {{
        strings:
            $check = "{0}"
        condition:
            any of them
    }}
    """.format(i)
        yara_tests.append(test_yara)

    for i in yara_tests:
        res = request_query(log, i)
        m = res.json()["matches"]
        assert len(m) == 1
        with open(m[0]["file"], "r") as file:
            text = file.read()
        assert text in files_to_detect

        res = request_query(log, i, ["anothertaint"])
        m = res.json()["matches"]
        assert len(m) == 0

        res = request_query(log, i, [random_taint])
        m = res.json()["matches"]
        assert len(m) == 1


@pytest.mark.timeout(30)
def test_translator_query_is_the_one_sent(add_files_to_index):
    """With yarax.translator = on the search runs on the query the
    YARA-X based translator made, and finds what it should."""
    if os.environ.get("MQUERY_E2E_TRANSLATOR") != "on":
        pytest.skip("the server under test does not run the translator")
    log = logging.getLogger()
    word = add_files_to_index["clue_words"][0]
    test_yara = """
    rule nymaim {{
        strings:
            $check = "{0}"
        condition:
            any of them
    }}
    """.format(word)

    res = request_query(log, test_yara)
    assert res.json()["job"]["status"] == "done"
    assert len(res.json()["matches"]) == 2

    job_id = res.json()["job"]["id"]
    res = requests.get(f"http://web:5000/api/job/{job_id}/translation")
    res.raise_for_status()
    translation = res.json()
    log.info("Translation: %s", translation)
    assert translation["mode"] == "on"
    assert translation["used"] == "yx2ursa", translation["note"]
    assert translation["yx2ursa_query"] == "{" + word.encode().hex() + "}"
    assert translation["rules"][0]["rule"] == "nymaim"


@pytest.mark.timeout(30)
def test_api_server_runs():
    log = logging.getLogger()
    res = requests.get("http://web:5000/api/server")
    log.info("API response: %s", res.json())
    res.raise_for_status()
    assert "version" in res.json()


@pytest.mark.timeout(120)
def test_second_pop_error_leaves_job_incomplete(monkeypatch):
    """An ursadb error on the second pop must not let the search finish.

    The search runs against the real Postgres, Redis and ursadb, in a worker
    group of its own that an in-process rq worker serves. That worker's
    second pop asks ursadb for an iterator that does not exist, so ursadb
    replies with a real error.
    """
    # Point mquery's config at the compose services before it is read.
    monkeypatch.setenv("REDIS_HOST", "redis")
    monkeypatch.setenv("MQUERY_BACKEND", "tcp://ursadb:9281")
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql://postgres:password@postgres:5432/mquery"
    )
    from redis import Redis
    from rq import Queue, SimpleWorker  # type: ignore
    from sqlmodel import delete

    from .. import db as dbmodule
    from ..config import app_config
    from ..db import Database
    from ..models.agentgroup import AgentGroup

    group = "e2e-pop-fault"
    db = Database(app_config.redis.host, app_config.redis.port)
    redis = Redis(app_config.redis.host, app_config.redis.port)
    queue = Queue(group, connection=redis)

    pops = []
    real_pop = UrsaDb.pop

    def second_pop_fails(ursa, iterator, count, **kwargs):
        pops.append(iterator)
        if len(pops) == 2:
            iterator = "0000000000000000"  # Not a live iterator.
        return real_pop(ursa, iterator, count, **kwargs)

    monkeypatch.setattr(UrsaDb, "pop", second_pop_fails)
    monkeypatch.setattr(dbmodule, "BATCH_SIZE", 4)

    db.register_active_agent(group, app_config.mquery.backend, {}, [])
    job_id = None
    try:
        agent = db.get_active_agents()[group]
        job_id = db.create_search_task(
            "pop_fault",
            "e2e",
            "rule pop_fault { condition: true }",
            0,
            "",
            [],
            {group: agent},
            "{}",
            [],
        )
        SimpleWorker([queue], connection=redis).work(burst=True)

        job = db.get_job(job_id)
        assert len(pops) >= 2
        assert job.total_files > 4
        assert job.status.value == "incomplete"
        assert job.error is not None
        assert "ursadb pop failed" in job.error
        assert job.files_processed == 4

        res = requests.get(
            f"http://web:5000/api/matches/{job_id}?offset=0&limit=50"
        )
        res.raise_for_status()
        assert res.json()["job"]["status"] == "incomplete"
    finally:
        # Leave no group behind that later searches would wait for.
        if job_id is not None:
            db.cancel_job(job_id)
            db.remove_query(job_id)
        with db.session() as session:
            session.execute(delete(AgentGroup).where(AgentGroup.name == group))
            session.commit()
        queue.empty()


@pytest.fixture(scope="session", autouse=True)
def add_files_to_index(check_operational):
    num_files = 100
    word_length = 10
    words_list = []

    for i in range(1, num_files):
        words_list.append(
            "".join(
                random.choice(string.ascii_uppercase + string.digits)
                for _ in range(word_length)
            )
        )

    random.shuffle(words_list)
    files_to_detect = words_list[:10]
    clue_words = words_list[:5]

    for i in range(1, 6):
        files_to_detect[i + 4] = (
            files_to_detect[i - 1] + files_to_detect[i + 4]
        )

    all_files = files_to_detect + files_to_detect[10:]
    random.shuffle(all_files)

    num = 0
    for i in all_files:
        num = num + 1
        with open("/mnt/samples/file{0}.txt".format(num), "w") as f:
            f.write(i)

    context = zmq.Context()
    socket = context.socket(zmq.REQ)
    socket.connect("tcp://ursadb:9281")

    socket.send_string(
        'index "/mnt/samples" with [gram3, text4, hash4, wide8];'
    )
    assert json.loads(socket.recv_string()).get("result").get("status") == "ok"

    return {"files_to_detect": files_to_detect, "clue_words": clue_words}


@pytest.fixture(scope="session", autouse=True)
def check_operational():
    log = logging.getLogger()

    for attempt in range(60):
        try:
            res = requests.get("http://web:5000/api/backend", timeout=1)
            res.raise_for_status()
            return
        except requests.exceptions.ConnectionError:
            if attempt % 15 == 0:
                log.info(
                    "Connection to mquery failed, retrying in a moment..."
                )
        except requests.exceptions.RequestException:
            if attempt % 15 == 0:
                log.info("Request to mquery failed, retrying...")

        time.sleep(1)


def request_query(log, i, taints=[]):
    res = requests.post(
        "http://web:5000/api/query",
        json={
            "method": "query",
            "raw_yara": i,
            "taints": taints,
        },
    )
    log.info("API response: %s", res.json())
    res.raise_for_status()

    query_hash = res.json()["query_hash"]

    for j in range(15):
        res = requests.get(
            f"http://web:5000/api/matches/{query_hash}?offset=0&limit=50"
        )
        log.info("API response: %s", res.json())
        job = res.json()["job"]
        if job["status"] in ("done", "cancelled") or (
            job["status"] == "incomplete" and job["retry_at"] is None
        ):
            break
        time.sleep(1)

    return res
