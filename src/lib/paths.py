"""File paths as raw POSIX bytes.

Sample names may hold any byte but NUL and "/". They travel as strings
with undecodable bytes kept as surrogate escapes, so every path round-trips
exactly from the catalog to the scan and the stored match.
"""

from typing import Union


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
