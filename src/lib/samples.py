"""The sample store: each sample can be kept as one zstd level-3 frame
with a checksum, in a file of its own named `<sha256>.zst`.

Whether a catalog file is a stored sample is its catalog row's to say
(CatalogFile.source, set only by `indexer add --store`), never its
name: a raw file may well be a zstd archive. A stored sample is the
bytes its frames hold. The scan worker and the sweep read it once and
decode it, YARA-X's `filesize` is the decoded length, and `ursadb build`
indexes the decoded bytes too.
"""

import os
from hashlib import sha256
from typing import List, Optional

import zstandard

SUFFIX = ".zst"
LEVEL = 3
# Compressed bytes fed to the decoder at once for a frame that does not
# say how large it is: 1 KiB decodes to at most some tens of MiB.
PIECE = 1024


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


def scan_size(path: str | bytes, stored: bool) -> Optional[int]:
    """The raw length YARA sees, when known at catalog registration."""
    try:
        if not stored:
            return os.stat(path).st_size
        # The store writes one frame with the original length in its header.
        with open(path, "rb") as handle:
            size = zstandard.frame_content_size(handle.read(18))
        return size if size >= 0 else None
    except (OSError, zstandard.ZstdError):
        return None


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
