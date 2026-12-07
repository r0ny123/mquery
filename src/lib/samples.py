"""The sample store: each sample is kept as zstd level-3 frames in a file
of its own, named `<sha256>.zst`.

The `.zst` suffix is what tells a stored sample from a raw file, so raw
corpora and the store sit side by side in one catalog, and raw files
keep working unchanged. A stored sample is the bytes its frames hold:
the scan worker reads it once and decodes it, YARA-X's `filesize` is
the decoded length, and `s2 build` indexes the decoded bytes too.
"""

import hashlib
import os
from typing import List

import zstandard

SUFFIX = ".zst"
LEVEL = 3
# Compressed bytes fed to the decoder at once. Small enough that output
# past the limit is noticed early, even for a frame that expands a lot.
PIECE = zstandard.DECOMPRESSION_RECOMMENDED_INPUT_SIZE


class Damaged(Exception):
    """The frames are not a whole, intact zstd sample."""


class TooLarge(Exception):
    """The sample holds more bytes than it may."""


def is_stored(path: str) -> bool:
    return path.endswith(SUFFIX)


def decode(blob: bytes, limit: int = 0) -> bytes:
    """The bytes a stored sample holds, one or more frames end to end.
    Raises Damaged for anything else, a frame cut short included, and
    TooLarge once there are more than `limit` bytes (0: no limit)."""
    decompressor = zstandard.ZstdDecompressor()
    try:
        claim = zstandard.frame_content_size(blob)
    except zstandard.ZstdError as exc:
        raise Damaged(str(exc)) from None
    if limit and 0 <= claim <= limit:
        # The store writes one frame with its length: decode it in one go.
        try:
            return decompressor.decompress(blob, allow_extra_data=False)
        except zstandard.ZstdError:
            pass  # Several frames, or damaged: the long way tells which.
    # Frame by frame, the output growing as it is decoded, whatever a
    # frame header claims.
    parts: List[bytes] = []
    total = pos = 0
    view = memoryview(blob)
    try:
        while pos < len(view):
            frame = decompressor.decompressobj()
            while not frame.eof:
                if pos >= len(view):
                    raise Damaged("frame cut short")
                piece = view[pos : pos + PIECE]
                pos += len(piece)
                parts.append(frame.decompress(piece))
                total += len(parts[-1])
                if limit and total > limit:
                    raise TooLarge()
            pos -= len(frame.unused_data)
    except zstandard.ZstdError as exc:
        raise Damaged(str(exc)) from None
    return b"".join(parts)


def store(source: str, store_dir: str) -> str:
    """Write the file at `source` into the store, once: gives the path
    of the stored sample, `<store_dir>/<sha256[:2]>/<sha256>.zst`."""
    with open(source, "rb") as handle:
        data = handle.read()
    digest = hashlib.sha256(data).hexdigest()
    folder = os.path.join(os.path.realpath(store_dir), digest[:2])
    path = os.path.join(folder, digest + SUFFIX)
    if os.path.exists(path):
        return path  # Stored samples are written once, never again.
    os.makedirs(folder, exist_ok=True)
    packed = zstandard.ZstdCompressor(
        level=LEVEL, write_checksum=True
    ).compress(data)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as handle:
        handle.write(packed)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    return path
