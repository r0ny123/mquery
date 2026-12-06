import base64
import binascii
import json
import os
import threading
import time
import zmq  # type: ignore
import logging
from typing import Dict, Any, Iterator, List, Optional, Union


Json = Dict[str, Any]


def escape(string: str) -> str:
    """Quote a string for the ursadb protocol.

    ursadb strings accept printable ASCII only, with \\" and \\\\ escaped. Every
    other byte (control characters, UTF-8, undecodable file name bytes) goes
    in as \\xHH, so any path or tag round-trips exactly.
    """
    out = []
    for byte in encode_path(string):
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


# What ursadb answers when a command's locks are taken. It says so before
# it runs any of the command, which is the only reason asking again is
# safe: no other error is retried, whatever its "retry" field says.
LOCK_REFUSAL = "Can't acquire lock"


# Datasets with this taint hold the cost guard's pilot: a sample of files
# that are indexed in other datasets too. Searches leave them out unless
# they ask for this taint by name.
PILOT_TAINT = "mquery-pilot"


class UrsaDbError(RuntimeError):
    """An explicit error returned by ursadb."""


def encode_path(path: str) -> bytes:
    """Encode a surrogateescape path string to raw POSIX bytes."""
    return path.encode("utf-8", "surrogateescape")


def decode_path(raw: bytes) -> str:
    """Decode raw POSIX bytes to a surrogateescape path string."""
    return raw.decode("utf-8", "surrogateescape")


def encodable(path: str) -> bool:
    """Whether a text column can hold the path (no surrogate escapes)."""
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def display_path(path: str) -> str:
    """UTF-8 safe representation of a file path for API display and UI."""
    return encode_path(path).decode("utf-8", "replace")


def fs_path(path: Union[str, bytes]) -> Union[str, bytes]:
    """Path safe for POSIX syscalls regardless of the process locale."""
    if isinstance(path, bytes) or path.isascii():
        return path
    return encode_path(path)


def _apply_raw_names(files: List[str], raw_names: Any) -> None:
    """Replace lossy entries in `files` with decoded bytes from `raw_names`."""
    if not isinstance(raw_names, dict):
        raise RuntimeError("Invalid ursadb pop raw_names")
    for idx_key, b64_val in raw_names.items():
        if (
            not isinstance(idx_key, str)
            or not idx_key.isdigit()
            or not isinstance(b64_val, str)
        ):
            raise RuntimeError("Invalid ursadb pop raw_names")
        idx = int(idx_key)
        if not 0 <= idx < len(files):
            raise RuntimeError("Invalid ursadb pop raw_names")
        try:
            decoded = decode_path(base64.b64decode(b64_val, validate=True))
        except (ValueError, binascii.Error):
            raise RuntimeError("Invalid ursadb pop raw_names")
        if not clean_name(decoded):
            raise RuntimeError("Invalid ursadb pop raw_names")
        files[idx] = decoded


def clean_name(name: Any) -> bool:
    """Can this be a file name from a healthy index? ursadb keeps one
    name per line, so an empty one or one with a line break (or NUL) is a
    sign of a damaged name list, not a file."""
    if (
        not isinstance(name, str)
        or not name.strip()
        or any(char in name for char in "\0\n\r")
    ):
        return False
    try:
        encode_path(name)
    except UnicodeEncodeError:
        return False
    return True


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
        """Send a command and wait for its reply, `recv_timeout` ms at
        most for the two together (negative: as long as it takes)."""
        logging.debug("Ursadb command: %s", command)
        socket = get_context().socket(zmq.REQ)
        try:
            socket.setsockopt(zmq.LINGER, 0)
            if recv_timeout >= 0:
                deadline = time.monotonic() + recv_timeout / 1000
                socket.setsockopt(zmq.SNDTIMEO, min(recv_timeout, 2000))
            socket.connect(self.backend)
            socket.send_string(command)
            if recv_timeout >= 0:
                left = int((deadline - time.monotonic()) * 1000)
                recv_timeout = max(left, 0)
            socket.setsockopt(zmq.RCVTIMEO, recv_timeout)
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
        res = self.__execute(command, recv_timeout=300_000)
        end = time.perf_counter()

        if not isinstance(res, dict):
            raise RuntimeError("Invalid ursadb select reply")
        if "error" in res:
            error = res["error"]
            if "result" in res or not isinstance(error, dict):
                raise RuntimeError("Invalid ursadb select error reply")
            return {
                "error": f"ursadb failed: {error.get('message', '(no message)')}"
            }

        result = res.get("result")
        if not isinstance(result, dict):
            raise RuntimeError("Invalid ursadb iterator select reply")
        # Before anything else: a count of zero from a search that skipped
        # damaged datasets is not "no candidates".
        quarantined = result.get("quarantined_datasets")
        if quarantined:
            raise QuarantinedDatasetsError(quarantined)
        if result.get("mode") != "iterator":
            raise RuntimeError("Invalid ursadb iterator select reply")
        iterator = result.get("iterator")
        count = result.get("file_count")
        if (
            not isinstance(iterator, str)
            or not iterator.strip()
            or type(count) is not int
            or not 0 <= count <= 2**63 - 1
        ):
            raise RuntimeError("Invalid ursadb iterator or candidate count")
        return {
            "time": (end - start),
            "iterator": iterator,
            "file_count": count,
        }

    def pop(
        self, iterator: str, count: int, timeout_ms: int = 300_000
    ) -> PopResult:
        """Pop exactly `count` names. Anything but a well-formed reply
        raises: after that nobody knows whether the iterator moved."""
        if count <= 0:
            raise ValueError("Iterator pop count must be positive")
        response = self.__execute(
            f"iterator {escape(iterator)} pop {count};",
            recv_timeout=max(1, timeout_ms),
        )
        if not isinstance(response, dict):
            raise RuntimeError("Invalid ursadb pop reply")
        if "error" in response:
            error = response["error"]
            if "result" in response or not isinstance(error, dict):
                raise RuntimeError("Invalid ursadb pop error reply")
            if error.get("retry") is True and str(
                error.get("message", "")
            ).startswith(LOCK_REFUSAL):
                # ursadb refused the lock before it touched the iterator.
                return PopResult(True, [], 0, 0)
            raise UrsaDbError(
                f"ursadb pop failed: {error.get('message', error)}"
            )

        result = response.get("result")
        if not isinstance(result, dict):
            raise RuntimeError("Invalid ursadb pop reply")
        files = result.get("files")
        position = result.get("iterator_position")
        total = result.get("total_files")
        if (
            not isinstance(files, list)
            or len(files) != count
            or not all(clean_name(name) for name in files)
            or type(position) is not int
            or type(total) is not int
            or not count <= position <= total
        ):
            raise RuntimeError("Invalid ursadb pop files or cursor")
        if "raw_names" in result:
            _apply_raw_names(files, result["raw_names"])
        return PopResult(False, files, position, total)

    def drop_empty_iterator(self, iterator: str) -> None:
        """ursadb keeps an iterator until it has been popped, even one
        with nothing in it. One pop lets it go."""
        self.__execute(f"iterator {escape(iterator)} pop 1;")

    def iter_files(self, query: str, batch_size: int) -> Iterator[str]:
        """Read a query iterator serially, for the indexing utilities."""
        result = self.query(query)
        if "error" in result:
            raise UrsaDbError(result["error"])
        iterator, total = result["iterator"], result["file_count"]
        offset = 0
        while offset < total:
            count = min(batch_size, total - offset)
            batch = self.pop(iterator, count)
            if batch.was_locked:
                raise UrsaDbError(
                    "Unexpected lock on a private ursadb iterator"
                )
            if (
                batch.total_files != total
                or batch.iterator_pos != offset + count
            ):
                raise RuntimeError("Inconsistent ursadb pop cursor")
            yield from batch.files
            offset += count

    def status(self) -> Json:
        return self.__execute("status;")

    def topology(self) -> Json:
        result = self.__execute("topology;")

        if "error" in result:
            raise RuntimeError(result["error"])

        return result["result"]

    def datasets(self) -> Json:
        return self.topology()["datasets"]

    def searchable_datasets(
        self, taints: Optional[List[str]] = None
    ) -> List[str]:
        """Ids of the datasets to search, all of them or none.

        topology lists only the healthy datasets, so a search over that
        list alone would quietly skip the quarantined ones. With `taints`,
        only the datasets that carry all of them (ursadb's own rule). The
        pilot's datasets repeat files of the others, so they are left out
        unless `taints` names the pilot.
        """
        topology = self.topology()
        if not isinstance(topology, dict):
            raise RuntimeError("Invalid ursadb topology reply")
        quarantined = topology.get("quarantined_datasets")
        if quarantined:
            raise QuarantinedDatasetsError(quarantined)
        datasets = topology.get("datasets")
        if not isinstance(datasets, dict):
            raise RuntimeError("Invalid ursadb dataset list")
        requested = set(taints or [])
        eligible = []
        for dataset_id, metadata in datasets.items():
            if (
                not isinstance(dataset_id, str)
                or not dataset_id.strip()
                or not isinstance(metadata, dict)
            ):
                raise RuntimeError("Invalid ursadb dataset entry")
            dataset_taints = metadata.get("taints")
            if not isinstance(dataset_taints, list) or any(
                not isinstance(taint, str) for taint in dataset_taints
            ):
                raise RuntimeError(
                    f"Invalid ursadb taints for dataset {dataset_id}"
                )
            if PILOT_TAINT in dataset_taints and PILOT_TAINT not in requested:
                continue
            if requested.issubset(dataset_taints):
                eligible.append(dataset_id)
        return eligible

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
