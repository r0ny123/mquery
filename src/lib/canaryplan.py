"""Widen an ursadb plan for audit sampling only."""

from typing import Any


SIZE_STEP = 64 * 1024
MAX_SIZE = 2**64 - 1


def threshold(minimum: int, terms: list[Any]) -> Any:
    if minimum <= 0:
        return "all"
    if len(terms) == 1:
        return terms[0]
    return {"min": minimum, "of": terms}


def literal_grams(data: bytes) -> list[bytes]:
    if len(data) == 3:
        return [data]
    grams = [data[i : i + 4] for i in range(len(data) - 3)]
    for i in range(len(data) - 7):
        wide = data[i : i + 8]
        if wide[1::2] == b"\0" * 4 and all(32 <= b <= 126 for b in wide[::2]):
            grams.append(wide)
    return grams


def relax(query: Any) -> Any:
    """A plan that admits every file `query` admits, and the files one
    gram, branch of a threshold, `near`, or size step away."""
    if not isinstance(query, dict):
        return "all"
    if "lit" in query:
        grams = literal_grams(bytes.fromhex(query["lit"]))
        terms = [{"lit": gram.hex()} for gram in dict.fromkeys(grams)]
        return threshold(len(terms) - 1, terms)
    if "near" in query:
        return relax(query["near"])
    for key in ("and", "or"):
        if key in query:
            return {key: [relax(child) for child in query[key]]}
    if "min" in query:
        return threshold(
            query["min"] - 1, [relax(child) for child in query["of"]]
        )
    for key in ("filesize_lt", "filesize_le"):
        if key in query:
            upper = query[key] + SIZE_STEP
            return {key: upper} if upper <= MAX_SIZE else "all"
    if "size" in query:
        return {
            "size": [
                [max(0, lo - SIZE_STEP), min(MAX_SIZE, hi + SIZE_STEP)]
                for lo, hi in query["size"]
            ]
        }
    return "all"
