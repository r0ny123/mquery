"""The process that compile children are forked from: what one request can
do to the others (nothing), and how all of it ends."""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ..lib import yarax
from .test_admission import RULE
from .test_translator import fake_translator

# A translator that does in the child what the source says.
OBEDIENT = """import glob, json, os, time
    if "hang" in source: time.sleep(60)
    if "crash" in source: os.abort()
    if "exit" in source: os._exit(3)
    seen = translate.__dict__.setdefault("seen", [])
    seen.append(source)
    files = filter(os.path.islink, glob.glob("/proc/self/fd/*"))
    said = json.dumps([seen, sorted(map(os.readlink, files))])
    return {"combined": said, "rules": []}"""


def ask(source, timeout=20):
    return yarax.translate_isolated(
        source, yarax.TranslateRequest(), timeout=timeout
    )


def group(leader):
    """The state of each process in a process group."""
    found = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            state, _, pgrp = stat.read_text().rpartition(")")[2].split()[:3]
        except OSError:
            continue  # Ended meanwhile.
        if int(pgrp) == leader:
            found[int(stat.parent.name)] = state
    return found


def wait_for(size, leader):
    deadline = time.monotonic() + 20
    while len(found := group(leader)) != size:
        assert time.monotonic() < deadline, found
        time.sleep(0.02)
    return found


def test_only_an_idle_child_warms_up(monkeypatch):
    warmed = []
    compile_rules = yarax.compile_rules

    def warm(source, **kwargs):
        warmed.append(compile_rules(source, **kwargs))

    monkeypatch.setattr(yarax, "compile_rules", warm)
    ours, child = socket.socketpair()
    with ours, child:
        yarax._warm_if_idle(child)
        assert len(warmed) == 1
        ours.sendall(b"x")
        yarax._warm_if_idle(child)
        assert len(warmed) == 1
        child.settimeout(1)
        assert child.recv(1) == b"x"


@pytest.fixture
def forker(tmp_path, monkeypatch):
    fake_translator(tmp_path, monkeypatch, OBEDIENT)
    with yarax.warm_compiler():
        yield yarax._forker[0].pid


def test_a_request_can_do_nothing_to_another(forker):
    ends = []
    hanging = threading.Thread(
        target=lambda: ends.append(ask("hang", timeout=3))
    )
    hanging.start()
    # The forker, the child that hangs and the one that waits.
    wait_for(3, forker)
    for number in range(3):
        assert "crashed (exit -6)" in ask("crash").error
        assert "crashed (exit 3)" in ask("exit").error
        said = ask(f"rule {number}").result["combined"]
        seen, (null, *sockets) = json.loads(said)
        assert seen == [f"rule {number}"]
        # Its request is its input and output. The other socket tells the
        # forker when it ends.
        assert null == "/dev/null"
        assert len(sockets) == 3 and len(set(sockets)) == 2
    assert not ends
    hanging.join()
    assert "within 3 seconds" in ends[0].error
    # The one that hung was killed and none is left as a zombie. It is the
    # same forker all along, in a group of its own, and has no threads.
    left = wait_for(2, forker)
    assert forker in left and "Z" not in left.values()
    assert os.listdir(f"/proc/{forker}/task") == [str(forker)]


def test_children_end_with_the_server(tmp_path, monkeypatch):
    fake_translator(tmp_path, monkeypatch, OBEDIENT)
    server = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import yarax\n"
            "with yarax.warm_compiler():\n"
            "    print(yarax._forker[0].pid, flush=True)\n"
            "    yarax.translate_isolated('hang', yarax.TranslateRequest())\n",
            os.path.dirname(yarax.__file__),
        ],
        stdout=subprocess.PIPE,
    )
    with server:
        assert server.stdout
        forker = int(server.stdout.readline())
        wait_for(3, forker)
        server.kill()
        # Zombies stay in a container whose first process reaps none.
        deadline = time.monotonic() + 20
        while set(group(forker).values()) - {"Z"}:
            assert time.monotonic() < deadline, group(forker)
            time.sleep(0.02)


def test_a_dead_waiting_child_is_replaced(forker):
    (waiting,) = set(wait_for(2, forker)) - {forker}
    os.kill(waiting, signal.SIGKILL)
    while group(forker)[waiting] != "Z":
        time.sleep(0.01)
    assert yarax.compile_isolated(RULE).blob
    assert yarax._forker[0].pid == forker
    assert "Z" not in wait_for(2, forker).values()


def test_a_dead_forker_is_replaced(forker):
    os.kill(forker, signal.SIGKILL)
    yarax._forker[0].wait()
    assert yarax.compile_isolated(RULE).blob
    assert yarax._forker[0].pid != forker


def test_a_forker_with_another_engine_serves_nothing(monkeypatch):
    """Not even if the engine of this process was put back since."""
    monkeypatch.setattr(yarax, "_forker", None)
    monkeypatch.setattr(yarax, "_LOADED", (0,))
    monkeypatch.setattr(yarax, "engine_replaced", lambda: False)
    with pytest.raises(yarax.CompileUnavailable, match="without an answer"):
        yarax.compile_isolated(RULE)
