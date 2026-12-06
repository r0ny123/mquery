"""Evaluate the translator IR over exact gram postings and file sizes.

Literals of four bytes or more require every 4-byte window (g4) and every
8-byte window that encodes four printable ASCII characters (0x20 to 0x7E)
in UTF-16LE (w4). Each w4 gram represents those four characters. The model
keeps their zero high bytes in the lookup key. Both walks check every byte
offset.

Literals of exactly three bytes use their single 3-byte gram (g3). Shorter
literals have no usable gram and select every file, as does an ``all`` leaf.
Filesize leaves use the size column.
"""

from collections import defaultdict
from functools import reduce
from operator import and_, or_

import numpy as np
from numpy.lib.stride_tricks import sliding_window_view

WINDOW_BATCH_SIZE = 1 << 20


def literal_grams(literal: bytes) -> set[tuple[int, int]]:
    """Use the window width to keep keys from different indexes distinct."""
    if len(literal) < 4:
        return (
            {(3, int.from_bytes(literal, "little"))}
            if len(literal) == 3
            else set()
        )
    grams = {
        (4, int.from_bytes(literal[i : i + 4], "little"))
        for i in range(len(literal) - 3)
    }
    for i in range(len(literal) - 7):
        window = literal[i : i + 8]
        if window[1::2] == b"\0" * 4 and all(
            0x20 <= byte <= 0x7E for byte in window[::2]
        ):
            grams.add((8, int.from_bytes(window, "little")))
    return grams


class Lookup:
    """Collect postings only for keys used by some rule."""

    def __init__(self, width: int, keys: set[int]):
        self.width = width
        self.keys = np.array(
            sorted(keys), dtype="<u8" if width == 8 else "<u4"
        )
        self.prefixes = np.zeros(1 << 16, dtype=bool)
        self.prefixes[self.keys & 0xFFFF] = True
        self.postings: dict[int, int] = defaultdict(int)

    def add(self, data: bytes, file_bit: int):
        if len(data) < self.width:
            return
        # Pad the last g3 window so it can also be read as a uint32.
        raw = data + b"\0" if self.width == 3 else data
        dtype = self.keys.dtype
        windows = sliding_window_view(
            np.frombuffer(raw, dtype="u1"), dtype.itemsize
        )
        # Keep the strided view so boundary windows stay intact and the
        # temporary arrays only have to hold one batch of windows.
        windows = windows.view(dtype)[:, 0]
        for start in range(0, len(windows), WINDOW_BATCH_SIZE):
            batch = windows[start : start + WINDOW_BATCH_SIZE]
            keys = batch[self.prefixes[batch & 0xFFFF]]
            if self.width == 3:
                keys &= 0xFFFFFF
            present = np.intersect1d(
                np.unique(keys), self.keys, assume_unique=True
            )
            for key in present:
                self.postings[int(key)] |= file_bit


class Model:
    def __init__(self, queries):
        self.literals: dict[bytes, set[tuple[int, int]]] = {}
        self.queries = {key: self.prepare(ir) for key, ir in queries.items()}
        keys: dict[int, set[int]] = defaultdict(set)
        for grams in self.literals.values():
            for width, gram in grams:
                keys[width].add(gram)
        self.lookups = {
            width: Lookup(width, grams) for width, grams in keys.items()
        }
        self.sizes: list[int] = []
        self.size_masks: dict[tuple[int, int], int] = {}

    def prepare(self, ir):
        """Validate every node, including branches that may never match."""
        match ir:
            case "all":
                return ("all",)
            case {"lit": str(value)} if len(ir) == 1:
                literal = bytes.fromhex(value)
                if literal not in self.literals:
                    self.literals[literal] = literal_grams(literal)
                return ("lit", literal)
            case {"filesize_lt": int(n)} if (
                len(ir) == 1 and type(n) is int and n >= 0
            ):
                return ("size", ((0, n - 1),))
            case {"filesize_le": int(n)} if (
                len(ir) == 1 and type(n) is int and n >= 0
            ):
                return ("size", ((0, n),))
            case {"size": list(ranges)} if len(ir) == 1 and all(
                isinstance(r, list)
                and len(r) == 2
                and all(type(n) is int for n in r)
                and 0 <= r[0] <= r[1]
                for r in ranges
            ):
                return ("size", tuple(map(tuple, ranges)))
            case {"and": list(children)} if len(ir) == 1 and children:
                return (
                    "and",
                    tuple(self.prepare(child) for child in children),
                )
            case {"or": list(children)} if len(ir) == 1 and children:
                return ("or", tuple(self.prepare(child) for child in children))
            case {"min": int(k), "of": list(children)} if (
                len(ir) == 2 and type(k) is int and 0 < k <= len(children)
            ):
                return (
                    "min",
                    k,
                    tuple(self.prepare(child) for child in children),
                )
        raise ValueError(f"invalid query IR: {ir!r}")

    @property
    def all_files(self):
        return (1 << len(self.sizes)) - 1

    def add(self, data: bytes):
        bit = 1 << len(self.sizes)
        for lookup in self.lookups.values():
            lookup.add(data, bit)
        self.sizes.append(len(data))
        self.size_masks.clear()

    def size_mask(self, lo, hi):
        if (lo, hi) not in self.size_masks:
            self.size_masks[lo, hi] = sum(
                1 << fid
                for fid, size in enumerate(self.sizes)
                if lo <= size <= hi
            )
        return self.size_masks[lo, hi]

    def evaluate(self, query, size_only=False) -> int:
        match query:
            case ("all",):
                return self.all_files
            case ("lit", literal):
                if size_only:
                    return self.all_files
                files = self.all_files
                for width, gram in self.literals[literal]:
                    files &= self.lookups[width].postings.get(gram, 0)
                    if not files:
                        break
                return files
            case ("size", ranges):
                return reduce(or_, (self.size_mask(*r) for r in ranges), 0)
            case ("and", children):
                return reduce(
                    and_,
                    (self.evaluate(child, size_only) for child in children),
                    self.all_files,
                )
            case ("or", children):
                return reduce(
                    or_,
                    (self.evaluate(child, size_only) for child in children),
                    0,
                )
            case ("min", k, children):
                # Each mask records the files satisfying at least that many
                # children. Update backwards so each child contributes once.
                at_least = [self.all_files] + [0] * k
                for child in children:
                    files = self.evaluate(child, size_only)
                    for n in range(k, 0, -1):
                        at_least[n] |= at_least[n - 1] & files
                return at_least[k]
        raise ValueError(f"invalid prepared query: {query!r}")

    def results(self):
        for key, query in self.queries.items():
            yield (
                key,
                self.evaluate(query),
                self.evaluate(query, size_only=True),
            )
