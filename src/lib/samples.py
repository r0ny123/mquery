"""The sample store: each sample is kept as one zstd level-3 frame with
a checksum. Samples are appended to pack files of about PACK_BYTES in
the order they are added, which is catalog id order, so reading them in
id order (a sweep, a sorted candidate list) reads the disk in order. A
packed sample's path names its pack and range (see `locate`). Older
stores keep a file per sample, `<sha256>-<tag>.zst`, which still reads.

Whether a catalog file is a stored sample is its catalog row's to say
(CatalogFile.source, set only by `indexer add --store`), never its
name: a raw file may well be a zstd archive. A stored sample is the
bytes its frames hold. The scan worker and the sweep read it once and
decode it, YARA-X's `filesize` is the decoded length, and `ursadb build`
indexes the decoded bytes too.
"""

import errno
import fcntl
import os
import re
import struct
from hashlib import sha256
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

import zstandard

try:
    from .paths import fs_path
except ImportError:
    from paths import fs_path  # type: ignore

SUFFIX = ".zst"
LEVEL = 3
# Compressed bytes fed to the decoder at once for a frame that does not
# say how large it is: 1 KiB decodes to at most some tens of MiB.
PIECE = 1024


PACKS = "packs"
PACK_BYTES = 1 << 30
# Each packed sample follows a zstd skippable frame that holds its name.
# So a range that runs past its sample's frames into the next record
# can't decode, and a pack can be read without the catalog.
SKIPPABLE = 0x184D2A5C
_PACKED = re.compile(
    r"^(?P<pack>.+\.pack)/(?P<offset>\d+)\+(?P<length>\d+)/[^/]+$"
)


class Damaged(Exception):
    """The frames are not a whole, intact, checksummed zstd sample."""


class TooLarge(Exception):
    """The sample holds more bytes than it may."""


def store_filename(digest: str, source: str) -> str:
    tag = sha256(os.fsencode(source)).hexdigest()[:16]
    return f"{digest}-{tag}{SUFFIX}"


def encode(data: bytes) -> bytes:
    compressor = zstandard.ZstdCompressor(level=LEVEL, write_checksum=True)
    return compressor.compress(data)


def scan_size(path: str, stored: bool) -> Optional[int]:
    """The raw length YARA sees, when known at catalog registration."""
    try:
        if not stored:
            return os.stat(fs_path(path)).st_size
        # The store writes one frame with the original length in its header.
        found = locate(path)
        file, offset, length = found or (path, 0, 18)
        with open(fs_path(file), "rb") as handle:
            size = zstandard.frame_content_size(
                os.pread(handle.fileno(), min(length, 18), offset)
            )
        return size if size >= 0 else None
    except (OSError, zstandard.ZstdError):
        return None


def locate(path: str) -> Optional[Tuple[str, int, int]]:
    """(pack file, offset, length) of a packed sample's path, which is
    `<pack>/<offset>+<length>/<name>`; None for a sample in a file of
    its own. No real file has such a path: a pack is not a directory."""
    found = _PACKED.match(path)
    if found is None:
        return None
    return found["pack"], int(found["offset"]), int(found["length"])


def read_range(fd: int, offset: int, length: int) -> bytes:
    """`length` bytes of the open file from `offset`, or OSError."""
    parts, done = [], 0
    while done < length:
        part = os.pread(fd, min(length - done, 1 << 30), offset + done)
        if not part:
            raise OSError(errno.EIO, "pack range cut short")
        parts.append(part)
        done += len(part)
    return b"".join(parts)


def open_stored(path: str) -> int:
    """Open a stored sample's file for reading. A packed sample comes as
    an anonymous file holding just its frames, so that every reader of
    a sample's file reads it the same way."""
    found = locate(path)
    if found is None:
        return os.open(
            fs_path(path), os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK
        )
    pack, offset, length = found
    fd = os.open(fs_path(pack), os.O_RDONLY | os.O_CLOEXEC)
    try:
        blob = read_range(fd, offset, length)
    finally:
        os.close(fd)
    out = os.memfd_create("sample", os.MFD_CLOEXEC)
    try:
        view = memoryview(blob)
        while view:
            view = view[os.write(out, view) :]
        os.lseek(out, 0, os.SEEK_SET)
    except BaseException:
        os.close(out)
        raise
    return out


def record(name: str) -> bytes:
    """The skippable frame before a packed sample named `name`."""
    payload = name.encode()
    return struct.pack("<II", SKIPPABLE, len(payload)) + payload


class PackWriter:
    """Appends samples to the packs of a store, one writer at a time (a
    lock on the packs directory) until closed. Bytes appended are only
    durable after `sync`; an append cut short by a crash is dead space
    that no path names. Packs are numbered in the order they are
    started: the next one after the last one there."""

    def __init__(self, store_dir: str) -> None:
        self.dir = Path(os.path.realpath(store_dir)) / PACKS
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = os.open(
            fs_path(str(self.dir / "lock")), os.O_RDWR | os.O_CREAT, 0o600
        )
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        self.fd: Optional[int] = None
        self.number = 0
        self.path = ""
        self.size = 0
        self.unsynced: Dict[str, int] = {}
        last = max(pack_numbers(self.dir), default=0)
        if last:
            self._open(last)

    def fresh(self) -> None:
        """Append to a pack that held nothing before from now on."""
        if self.size:
            self._open(self.number + 1)

    def _open(self, number: int) -> None:
        if self.fd is not None:
            self.unsynced[self.path] = self.fd
        self.number = number
        self.path = str(self.dir / f"{number:08d}.pack")
        self.fd = os.open(
            fs_path(self.path),
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC,
            0o600,
        )
        self.size = os.fstat(self.fd).st_size
        self.unsynced[self.path] = self.fd

    def append(self, frames: bytes, name: str) -> str:
        """Append a sample's frames; gives its path."""
        if self.fd is None or self.size >= PACK_BYTES:
            self._open(max(pack_numbers(self.dir), default=0) + 1)
        assert self.fd is not None
        head = record(name)
        view = memoryview(head + frames)
        while view:
            view = view[os.write(self.fd, view) :]
        offset = self.size + len(head)
        self.size += len(head) + len(frames)
        return f"{self.path}/{offset}+{len(frames)}/{name}"

    def rewind(self, number: int, size: int) -> None:
        """Drop what was appended since the writer was at `size` bytes of
        pack `number`: the packs started since, and the rest of that one."""
        for later in range(number + 1, self.number + 1):
            os.unlink(fs_path(str(self.dir / f"{later:08d}.pack")))
        if self.number != number:
            old = self.unsynced.pop(str(self.dir / f"{number:08d}.pack"), None)
            if old is not None:
                os.close(old)
            if not number:  # Nothing was there before.
                self.fd, self.number, self.size = None, 0, 0
                return
            self._open(number)
        if self.fd is None:  # Nothing was appended.
            return
        os.ftruncate(self.fd, size)
        os.fsync(self.fd)
        self.size = size

    def sync(self) -> None:
        """Make what was appended durable."""
        for fd in self.unsynced.values():
            os.fsync(fd)
        dirfd = os.open(fs_path(str(self.dir)), os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        for fd in self.unsynced.values():
            if fd != self.fd:
                os.close(fd)
        self.unsynced = {} if self.fd is None else {self.path: self.fd}

    def close(self) -> None:
        for fd in set(self.unsynced.values()) | {self.fd or -1}:
            if fd >= 0:
                os.close(fd)
        self.fd, self.unsynced = None, {}
        os.close(self.lock)

    def __enter__(self) -> "PackWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def pack_numbers(packs_dir: Path) -> Iterator[int]:
    for entry in os.listdir(packs_dir):
        stem, _, ext = entry.partition(".")
        if ext == "pack" and stem.isdigit():
            yield int(stem)


def decode(blob: bytes, limit: int = 0) -> bytes:
    """The bytes a stored sample holds, one or more frames end to end.
    Raises Damaged for anything else (a frame cut short, or without a
    checksum, included), and TooLarge once there are, or a frame header
    says there will be, more than `limit` bytes (0: no limit)."""
    decompressor = zstandard.ZstdDecompressor()
    parts: List[bytes] = []
    total = pos = 0
    view = memoryview(blob)
    try:
        while pos < len(view) or not parts:
            header = zstandard.get_frame_parameters(view[pos:])
            if not header.has_checksum:
                raise Damaged("frame without a checksum")
            claim = header.content_size
            sized = claim != zstandard.CONTENTSIZE_UNKNOWN
            if limit and sized and total + claim > limit:
                raise TooLarge()
            # A sized frame comes out in one piece, up to 64 MiB.
            frame = decompressor.decompressobj(
                write_size=max(1, min(claim, 1 << 26)) if sized else 1 << 16
            )
            while not frame.eof:
                if pos >= len(view):
                    raise Damaged("frame cut short")
                piece = view[pos:] if sized else view[pos : pos + PIECE]
                pos += len(piece)
                parts.append(frame.decompress(piece))
                total += len(parts[-1])
                if limit and total > limit:
                    raise TooLarge()
            pos -= len(frame.unused_data)
    except zstandard.ZstdError as exc:
        raise Damaged(str(exc)) from None
    return b"".join(parts)
