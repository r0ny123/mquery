"""Hashes and import hashes of catalog files, kept from the scans that made
YARA-X work them out, for later searches.

No index holds such a value, so the first search for one scans every file.
Its scan process has YARA-X tell the value of each (see yarax.teller), and
it is kept under the file's catalog id, which stands for one version of
the file. A later search scans the files that have a value it asks for,
those whose value nobody told yet, and those that match without one.

A file is left out only for a value that YARA-X gave for it: whatever is
missing or in doubt makes it a candidate. So does a raw file that is not the
one registered any more (see indexbackend.candidate_rows).
"""

import json
from typing import Any, Collection, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import text
from sqlmodel import Session

from . import yarax

# In place of a file's value: nobody told it yet, or a canary audit found
# it wrong. Every search asks for these too.
UNKNOWN, DISTRUSTED = 0, 1
# Catalog ids that a watermark moves up by at a time.
PIECE = 100_000

# Up to where every file of a group has a row (see LearnedValue).
_WATERMARK = text(
    "SELECT coalesce(max(catalog_file_id), 0) FROM learnedvalue"
    " WHERE name = :mark"
)
# The active files of a group above it, up to an id, that have none.
_UNTOLD = """
    SELECT c.id FROM catalogfile c
    WHERE c.agent_group = :group AND c.id > :known AND c.id <= :upto
      AND c.retired_ns IS NULL AND NOT EXISTS (
        SELECT FROM learnedvalue v
        WHERE v.name = :name AND v.catalog_file_id = c.id
          -- Said again for the planner.
          AND v.catalog_file_id > :known AND v.catalog_file_id <= :upto
      )
"""
# With those that have a wanted value, and those retired since the pin,
# which may have been left without a row for that. NULL when they are more
# than `most`.
_MAY_HAVE = text(
    f"""
    SELECT CASE WHEN count(*) <= :most
        THEN coalesce(array_agg(id), '{{}}') END
    FROM (
        {_UNTOLD}
        UNION ALL
        SELECT c.id FROM catalogfile c
        WHERE c.agent_group = :group AND c.id <= :upto AND c.retired_ns > :pin
        UNION ALL
        SELECT c.id FROM learnedvalue v
        JOIN catalogfile c ON c.id = v.catalog_file_id
        WHERE v.name = :name AND v.value = ANY(CAST(:wanted AS bigint[]))
          AND c.agent_group = :group AND c.id <= :upto
        LIMIT :most + 1
    ) AS few
    """
)
# Whether at least half of the files above a watermark have a row, judged
# by every n-th id: there may be millions, and a search is waiting. The name
# is a subquery because Postgres takes one that its statistics don't have
# yet for rare, and would read all of its rows for each file.
_MOSTLY_TOLD = text(
    """
    SELECT 2 * count(v.name) >= count(*)
    FROM generate_series(:known + 1, :upto, (:upto - :known) / 1000 + 1) nth
    JOIN catalogfile c ON c.id = nth
    LEFT JOIN learnedvalue v
        ON v.name = (SELECT :name) AND v.catalog_file_id = nth
    WHERE c.agent_group = :group AND c.retired_ns IS NULL
    """
)
# In id order, so that two writers never wait for each other.
_SAVE = text(
    f"""
    INSERT INTO learnedvalue AS kept (name, catalog_file_id, value)
    SELECT :name, * FROM unnest(
        CAST(:ids AS bigint[]), CAST(:values AS bigint[]))
    ORDER BY 2
    ON CONFLICT (name, catalog_file_id) DO UPDATE SET value = excluded.value
    WHERE kept.value = {UNKNOWN}
    """
)
Wanted = Dict[str, List[Optional[int]]]


def key(name: str) -> str:
    """The name a value of yarax.TOLD is kept under. What an import hash is
    depends on how the YARA-X build reads the file."""
    if name != "imphash":
        return name
    return f"{name} {yarax.engine_build_hash()[:12]}"


def names(translation: Any) -> Optional[List[str]]:
    """What a search with the `translation` learns and looks up
    (Job.learns). None when no value narrows it."""
    facts = (translation or {}).get("facts")
    if not facts:
        return None
    return sorted(map(key, {name for name, _ in facts["values"]}))


def told_as(learns: Collection[str]) -> Tuple[str, ...]:
    """The values in yarax.TOLD that this build has `learns` names for."""
    return tuple(n for n in yarax.TOLD if learns and key(n) in learns)


def plan(
    ir: Any, facts: Any, learns: Optional[List[str]], pinned_ns: Optional[int]
) -> Any:
    """The query `ir`, with what the search asks of the values if it may:
    the numbers `wanted` of each name, of files active at its pin, and the
    query `left` for a file with none of them (see yx2ursa's `facts`). It
    may not when another build's import hashes are to say so."""
    if not (facts and learns) or len(told_as(learns)) < len(learns):
        return ir
    wanted: Wanted = {name: [UNKNOWN, DISTRUSTED] for name in learns}
    for name, value in facts["values"]:
        try:
            wanted[key(name)].append(_number(value))
        except ValueError:
            pass  # Not a hash, so no file has it.
    return dict(wanted=wanted, pin=pinned_ns, left=facts["ir"], ir=ir)


def by_content(ir: Any) -> bool:
    """Whether each file that the query `ir` selects, if it is not None for
    no file, holds one of its literals."""
    if ir is None or "lit" in ir:
        return True
    if "near" in ir:
        return by_content(ir["near"])
    if "and" in ir:
        return any(map(by_content, ir["and"]))
    if "or" in ir:
        return all(map(by_content, ir["or"]))
    if "of" in ir:
        return sum(map(by_content, ir["of"])) > len(ir["of"]) - ir["min"]
    return False


def unwrap(ir: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """What `plan` added to a query, if it did, and the query itself."""
    if not ir.startswith('{"wanted": '):
        return None, ir
    asked = json.loads(ir)
    return asked, json.dumps(asked["ir"])


def _number(value: Optional[str]) -> Optional[int]:
    """The first 8 bytes of a hash. Files that share them are all scanned."""
    if value is None:
        return None
    return int.from_bytes(bytes.fromhex(value[:16]), "big", signed=True)


def array(numbers: Iterable[Optional[int]]) -> str:
    return f"{{{','.join('NULL' if n is None else str(n) for n in numbers)}}}"


def may_have(
    session: Session, group: str, upto: int, asked: Dict[str, Any], most: int
) -> Optional[Set[int]]:
    """The files of the group up to `upto` that may have a value `asked` for
    in a `plan`. None when they are more than `most` for one name."""
    found: Set[int] = set()
    scope = dict(group=group, upto=upto, pin=asked["pin"], most=most)
    for name, numbers in asked["wanted"].items():
        known = session.execute(_WATERMARK, dict(mark=f"{name} of {group}"))
        scope.update(name=name, known=known.scalar_one())
        scope.update(wanted=array(numbers))
        ids = session.execute(_MAY_HAVE, scope).scalar_one()
        if ids is None:
            return None
        found.update(ids)
    return found


def _save(session: Session, name: str, rows: Dict[int, Optional[int]]) -> None:
    params = dict(name=name, ids=array(rows), values=array(rows.values()))
    session.execute(_SAVE, params)


def save(session: Session, told: Dict[int, Dict[str, Optional[str]]]) -> None:
    """Keep what a scan told, by catalog id and name in yarax.TOLD. What is
    there already stays, a distrusted value too."""
    for name in sorted({name for values in told.values() for name in values}):
        rows = {id: v[name] for id, v in told.items() if name in v}
        numbers = {id: _number(value) for id, value in rows.items()}
        _save(session, key(name), numbers)


def advance(
    session: Session, group: str, learns: List[str], upto: int
) -> bool:
    """Move the watermarks up by a PIECE, or to `upto`: the files without a
    row get an UNKNOWN one. Not when they are most of those above it: a
    search does better to scan every file then, which tells the values of
    all. Whether one moved."""
    moved = False
    for name in learns:
        mark = f"{name} of {group}"
        known = session.execute(_WATERMARK, dict(mark=mark)).scalar_one()
        scope = dict(group=group, name=name, known=known, upto=upto)
        if known < upto and session.execute(_MOSTLY_TOLD, scope).scalar_one():
            last = min(upto, known + PIECE)
            untold = session.execute(text(_UNTOLD), {**scope, "upto": last})
            _save(session, name, dict.fromkeys(untold.scalars(), UNKNOWN))
            _save(session, mark, {last: None})
            moved = True
    return moved


def distrust(session: Session, learns: Iterable[str], id: int) -> None:
    """Have every search for one of the values scan the file from now on."""
    session.execute(
        text(
            f"UPDATE learnedvalue SET value = {DISTRUSTED}"
            " WHERE name = ANY(:learns) AND catalog_file_id = :id"
        ),
        dict(learns=list(learns), id=id),
    )
