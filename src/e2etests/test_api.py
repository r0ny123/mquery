"""End-to-end tests for the whole infrastructure."""

import logging
import string
import time
import pytest
import requests
import random
import os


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
def test_translator_query_is_the_one_sent(add_files_to_index):
    """The search runs on the query the YARA-X based translator made, and
    finds what it should."""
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
    assert translation["query"] == "{" + word.encode().hex() + "}", (
        translation["note"]
    )
    assert translation["rules"][0]["rule"] == "nymaim"


@pytest.mark.timeout(30)
def test_client_hunt(add_files_to_index):
    word = add_files_to_index["clue_words"][0]
    rule = f'rule sdk_hunt {{ strings: $a = "{word}" condition: $a }}'
    url = "http://web:5000"

    from mquery_client import Client

    with Client(url) as client:
        job = client.wait(client.submit(rule))
        matches = list(client.matches(job["id"], page_size=1))

    assert job["status"] == "done", job
    assert len({match["id"] for match in matches}) == len(matches) == 2
    assert all("sdk_hunt" in match["matches"] for match in matches)


@pytest.mark.timeout(30)
def test_api_server_runs():
    log = logging.getLogger()
    res = requests.get("http://web:5000/api/server")
    log.info("API response: %s", res.json())
    res.raise_for_status()
    assert "version" in res.json()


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

    # Into the catalog of the daemon's group. Without a generation built
    # yet, a search scans every catalog file (the tail of the index).
    os.environ.setdefault(
        "DATABASE_URL", "postgresql://postgres:password@postgres:5432/mquery"
    )
    from ..db import Database
    from ..s2indexer import add_files

    paths = [f"/mnt/samples/file{n}.txt" for n in range(1, num + 1)]
    assert len(add_files(Database(), "default", paths)) == num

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
