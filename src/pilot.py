"""Build the cost guard's pilot: the indexed files that are large enough
to sway a lane on their own, and a seeded random sample of the rest,
indexed again in datasets of their own (see lanes.py).

    mquery-pilot --size 16384 --seed 1

File sizes are heavy-tailed: in a malware collection a few hundred files
can hold a quarter of the bytes. A uniform sample of files misses most of
them, so a rule that matches only large files looks cheap. So the pilot
takes every file of at least a tenth of the interactive lane's share of
the indexed bytes as itself (at most half the pilot, the largest first),
and fills the rest with the `size` names among the others that have the
smallest keyed hash of the name. A sampled file stands for as many files
as there are others per sampled one. The sample is uniform, does not
depend on the order ursadb lists names in, and the same seed over the
same index picks the same files.

Every indexed file is looked at once (os.stat) to find the large ones.
The old pilot is dropped before the new one is indexed, so for a moment
there is none, and searches submitted then go to the batch lane. Run it
again now and then: a pilot that no longer looks like the index (because
the index has grown in a new direction) estimates badly.
"""

import argparse
import hashlib
import heapq
import logging
import os
from typing import Dict, Iterable, Iterator, List, Tuple

from sqlmodel import delete

from .config import app_config
from .db import Database
from .lib.ursadb import (
    PILOT_TAINT,
    UrsaDb,
    display_path,
    encode_path,
    escape,
    fs_path,
)
from .models.pilotfile import PilotFile

INDEX_CHUNK = 1000


def sample(names: Iterable[str], size: int, seed: int) -> List[str]:
    """The `size` names with the smallest keyed hash, in hash order."""
    key = f"{seed}:".encode()

    def rank(name: str) -> bytes:
        return hashlib.blake2b(encode_path(name), key=key[:64]).digest()

    return heapq.nsmallest(size, names, key=rank)


def choose(sizes: Dict[str, int], size: int, seed: int) -> Dict[str, float]:
    """The pilot for files of the given sizes: each chosen name with the
    number of files it stands for."""
    total = sum(sizes.values())
    large = total * app_config.lanes.interactive / 10
    by_size = sorted(sizes, key=lambda name: (-sizes[name], name))
    census = [
        name for name in by_size[: size // 2] if total and sizes[name] >= large
    ]
    chosen = dict.fromkeys(census, 1.0)
    rest = by_size[len(census) :]
    picked = sample(rest, size - len(census), seed)
    for name in picked:
        chosen[name] = len(rest) / len(picked)
    return chosen


def indexed_names(ursa: UrsaDb, datasets: List[str]) -> Iterator[str]:
    """Every name in the given datasets."""
    for dataset in datasets:
        result = ursa.query("{}", dataset=dataset)
        if "error" in result:
            raise RuntimeError(result["error"])
        iterator, total, done = result["iterator"], result["file_count"], 0
        while done < total:
            pop = ursa.pop(iterator, min(10000, total - done))
            if pop.was_locked:
                raise RuntimeError("Unexpected lock on a private iterator")
            done += len(pop.files)
            yield from pop.files


def build(
    db: Database, backend: str, size: int, seed: int
) -> Dict[str, float]:
    """Choose, index and record a new pilot. Returns its weights by
    name."""
    ursa = UrsaDb(backend)
    datasets = ursa.topology()["datasets"]
    old = [
        dataset_id
        for dataset_id, meta in datasets.items()
        if PILOT_TAINT in meta.get("taints", [])
    ]
    corpus = [dataset_id for dataset_id in datasets if dataset_id not in old]
    types = sorted(
        {
            index["type"]
            for dataset_id in corpus
            for index in datasets[dataset_id].get("indexes", [])
        }
    )
    if not corpus or not types:
        raise RuntimeError("Nothing is indexed, so there is nothing to sample")

    sizes: Dict[str, int] = {}
    taints: Dict[str, Tuple[str, ...]] = {}
    for dataset_id in corpus:
        carried = tuple(sorted(datasets[dataset_id].get("taints", [])))
        for name in indexed_names(ursa, [dataset_id]):
            if name in sizes:
                continue
            try:
                sizes[name] = os.stat(fs_path(name)).st_size
            except OSError:
                logging.warning(
                    "Pilot: cannot stat %s, left out", display_path(name)
                )
                continue
            taints[name] = carried
    chosen = choose(sizes, size, seed)
    logging.info(
        "Pilot: %d files of %d bytes, standing for %d files of %d bytes",
        len(chosen),
        sum(sizes[name] for name in chosen),
        len(sizes),
        sum(sizes.values()),
    )

    for dataset_id in old:
        ursa.execute_command(f"dataset {escape(dataset_id)} drop;")
    with db.session() as session:
        session.execute(delete(PilotFile).where(PilotFile.backend == backend))
        session.commit()
    # Each file goes into a pilot dataset with the taints of its own, so
    # that a search limited to some taints is tried on its part only.
    for carried in sorted(set(taints[name] for name in chosen)):
        names = [name for name in chosen if taints[name] == carried]
        for start in range(0, len(names), INDEX_CHUNK):
            ursa.index(
                names[start : start + INDEX_CHUNK],
                index_types=types,
                tags=[PILOT_TAINT, *carried],
                verify_duplicates=False,
            )
    with db.session() as session:
        session.add_all(
            PilotFile(
                backend=backend,
                name=name,
                size=sizes[name],
                weight=weight,
                taints=list(taints[name]),
            )
            for name, weight in chosen.items()
        )
        session.commit()
    return chosen


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--ursadb", default=app_config.mquery.backend)
    parser.add_argument("--size", type=int, default=16384)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args()
    build(Database(), args.ursadb, args.size, args.seed)


if __name__ == "__main__":
    main()
