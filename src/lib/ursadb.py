import json
import os
import threading
import time
import zmq  # type: ignore
import logging
from typing import Dict, Any, List, Optional


Json = Dict[str, Any]


def escape(string: str) -> str:
    """Quote a string for the ursadb protocol.

    ursadb strings accept printable ASCII only, with \\" and \\\\ escaped. Every
    other byte (control characters, UTF-8, undecodable file name bytes) goes
    in as \\xHH, so any path or tag round-trips exactly.
    """
    out = []
    for byte in os.fsencode(string):
        if byte in (0x22, 0x5C):  # " and \
            out.append("\\" + chr(byte))
        elif 0x20 <= byte <= 0x7E:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return '"' + "".join(out) + '"'


_context: Optional[zmq.Context] = None
_context_pid = -1
_context_lock = threading.Lock()


def get_context() -> zmq.Context:
    """One zmq context per process, shared by all UrsaDb objects.

    Contexts are thread safe (sockets are not, so every call still opens
    its own socket), and creating one per command meant a new set of IO
    threads for each request. A context must not cross fork(): the indexer
    forks its workers, so a context made before the fork is not reused.
    """
    global _context, _context_pid
    with _context_lock:
        if _context is None or _context_pid != os.getpid():
            _context = zmq.Context()
            _context_pid = os.getpid()
        return _context


class PopResult:
    def __init__(
        self,
        was_locked: bool,
        files: List[str],
        iterator_pos: int,
        total_files: int,
    ) -> None:
        self.was_locked = was_locked
        self.files = files
        self.iterator_pos = iterator_pos
        self.total_files = total_files

    @property
    def iterator_empty(self) -> bool:
        """Is it safe to remove the iterator after this operation?"""
        if self.was_locked:
            return False
        return self.iterator_pos >= self.total_files

    def __str__(self) -> str:
        """Pretty-print iterator showing all important information."""
        tag = "[locked] " if self.was_locked else ""
        pos = f"{self.iterator_pos}/{self.total_files}"
        return f"iterator {tag}with {len(self.files)} files ({pos})"


class QuarantinedDatasetsError(RuntimeError):
    """ursadb answered, but without searching some damaged datasets.

    Their files may match, so the answer is incomplete and the job must not
    be reported as done.
    """

    def __init__(self, datasets: List[str]) -> None:
        self.datasets = datasets
        super().__init__(
            "ursadb skipped quarantined datasets, results would be "
            "incomplete: " + ", ".join(datasets)
        )


class UrsaDb:
    def __init__(self, backend: str) -> None:
        self.backend = backend

    def __execute(self, command: str, recv_timeout: int = 2000) -> Json:
        logging.debug("Ursadb command: %s", command)
        socket = get_context().socket(zmq.REQ)
        try:
            socket.setsockopt(zmq.LINGER, 0)
            socket.setsockopt(zmq.RCVTIMEO, recv_timeout)
            socket.connect(self.backend)
            socket.send_string(command)
            return json.loads(socket.recv_string())
        finally:
            socket.close()

    def query(
        self,
        query: str,
        taints: List[str] | None = None,
        dataset: Optional[str] = None,
    ) -> Json:
        command = "select "
        if taints:
            taints_str = ", ".join(escape(t) for t in taints)
            command += f"with taints [{taints_str}] "
        if dataset:
            command += f"with datasets [{escape(dataset)}] "
        command += f"into iterator {query};"

        start = time.perf_counter()
        res = self.__execute(command, recv_timeout=-1)
        end = time.perf_counter()

        if "error" in res:
            error = res.get("error", {}).get("message", "(no message)")
            return {"error": f"ursadb failed: {error}"}

        quarantined = res["result"].get("quarantined_datasets")
        if quarantined:
            raise QuarantinedDatasetsError(quarantined)

        return {
            "time": (end - start),
            "iterator": res["result"]["iterator"],
            "file_count": res["result"]["file_count"],
        }

    def pop(self, iterator: str, count: int) -> PopResult:
        res = self.__execute(f'iterator "{iterator}" pop {count};', -1)

        if "error" in res:
            if res["error"].get("retry", False):
                # iterator locked, try again in a sec
                return PopResult(True, [], 0, 0)
            # return empty file set - this will clear the job from the db!
            return PopResult(False, [], 0, 0)

        res = res["result"]
        iterator_pos = res["iterator_position"]
        total_files = res["total_files"]
        return PopResult(False, res["files"], iterator_pos, total_files)

    def status(self) -> Json:
        return self.__execute("status;")

    def topology(self) -> Json:
        result = self.__execute("topology;")

        if "error" in result:
            raise RuntimeError(result["error"])

        return result["result"]

    def datasets(self) -> Json:
        return self.topology()["datasets"]

    def searchable_datasets(self) -> List[str]:
        """Ids of the datasets to search, all of them or none.

        topology lists only the healthy datasets, so a search over that
        list alone would quietly skip the quarantined ones.
        """
        topology = self.topology()
        quarantined = topology.get("quarantined_datasets")
        if quarantined:
            raise QuarantinedDatasetsError(quarantined)
        return list(topology["datasets"].keys())

    def execute_command(self, command: str) -> Json:
        return self.__execute(command, -1)

    def index(
        self,
        paths: list[str],
        *,
        index_types: list[str],
        tags: list[str] = [],
        verify_duplicates=True,
    ):
        quoted_paths = [escape(path) for path in paths]

        file_list = " ".join(quoted_paths)
        with_specifier = "with [" + ", ".join(index_types) + "]"
        tags_specifier = (
            "with taints [" + ", ".join(escape(t) for t in tags) + "]"
        )
        nocheck = "" if verify_duplicates else " nocheck"

        command = " ".join(
            [
                "index",
                file_list,
                with_specifier,
                tags_specifier,
                nocheck,
            ]
        )
        res = self.execute_command(command + ";")
        if "error" in res:
            # Don't pretend the files were indexed: the caller would drop
            # them from the queue and they would be lost for good.
            raise RuntimeError(
                "ursadb failed to index: "
                + str(res["error"].get("message", res["error"]))
            )
        return res
