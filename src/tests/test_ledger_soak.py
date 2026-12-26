"""Random runs of the hunt ledger against a plain model of the corpus.

A program is a list of steps: files come, change and go, generations are
published, the index loses files and is repaired, workers of two releases
run side by side, searches are submitted,
kept live and cancelled, workers die between any two commits, answer late
or change what they read, and canaries run. After each step every search
that ended is compared with the model. A search may only miss a file
the index lost at its select, or one that a search with the same ledger
lost before and no canary has reported yet.

CI runs a few seeds. For a long run:
    MQUERY_SOAK_SECONDS=86400 MQUERY_SOAK_SEED=1 pytest tests/test_ledger_soak.py
A failure prints the shortest program found that still fails, to be run
again with MQUERY_SOAK_PROGRAM='[...]'.
"""

from hashlib import md5, sha256
import json
import os
import random
import re
import shutil
import time
from collections import Counter, defaultdict
from contextlib import suppress
from types import SimpleNamespace

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import NoResultFound
from sqlmodel import SQLModel

from .conftest import move_clock
from .test_index_backend import (  # noqa: F401 (fixtures)
    app,
    dbmodule,
    fake_ursadb,
    huntcanary,
    huntcertificate,
    indexbackend,
    indexer,
    metadata,
    reuse,
    samples,
    tasks,
    ursadb_hunt,
)

learned = indexbackend.learned
GROUPS = ("default", "other")
# The text each rule looks for. The third one reads every file, and the
# last two ask for the hash of a file, one of them for nothing else.
NEEDLES = (b"HIT!", b"NEE!", b"", None, b"NEE!")
CONTENTS = (b"HIT! %d", b"NEE! %d", b"HIT! and NEE! %d", b"zzz %d")
# Step name -> how often it is drawn.
STEPS = dict(
    stored=6,
    raw=3,
    readd=3,
    retire=3,
    publish=6,
    submit=9,
    work=14,
    drain=5,
    hold=5,
    late=5,
    older=3,
    crash=5,
    expire=2,
    blind=2,
    keep=4,
    cancel=1,
    lose=4,
    repair=2,
    upgrade=1,
    canary=5,
    slow=4,
    config=1,
)
# Failures the product logs and goes on from, which must not happen here.
SWALLOWED = ("could not store", "could not catch up", "could not queue")


SALTED = (reuse, huntcanary, huntcertificate)


class Killed(BaseException):
    """The worker died at a commit: nothing handles it."""


class Soak:
    def __init__(self, hunt, ursadb, monkeypatch, tmp_path, caplog):
        self.hunt, self.db, self.root = hunt, hunt.db, tmp_path
        self.counts = Counter()
        self.programs = 0
        self.kill_at = None
        self.blind = False
        self.log = caplog
        move_clock(self.db.engine, lambda _: self.now)
        live = staticmethod(lambda *_, **__: 3)  # Small selects spread.
        monkeypatch.setattr(dbmodule.Database, "_live_workers", live)
        event.listen(self.db.engine, "commit", self._on_commit)
        ursadb.select = self._select
        self.resolve = indexbackend.resolve_ursadb_ir
        monkeypatch.setattr(indexbackend, "resolve_ursadb_ir", self._ir)
        canary = SimpleNamespace(canary=SimpleNamespace(enabled=True))
        monkeypatch.setattr(huntcertificate, "app_config", canary)
        monkeypatch.setattr(
            huntcanary,
            "_bounded",
            lambda audit: huntcanary._run(self.db, audit),
        )
        monkeypatch.setattr(
            tasks.PluginManager,
            "changes_bytes",
            property(lambda _: self.blind),
        )
        for module in SALTED:
            monkeypatch.setattr(module, "INDEX_SALT", 1)
        # A few files make many batches, windows and chunks.
        for name, size in dict(
            BATCH_SIZE=2, BATCH_WINDOW=2, STREAM_REFILL=2, SPREAD_MIN_BYTES=1
        ).items():
            monkeypatch.setattr(dbmodule, name, size)
        monkeypatch.setattr(tasks, "POP_SIZE", 4)
        monkeypatch.setattr(indexbackend, "COUNT_STEP", 5)
        # Files are searched right after they are written, but for this
        # one more tick of the kernel's clock.
        monkeypatch.setattr(metadata, "FINE_SLACK_NS", 5 * 10**6)
        self.earlier = reuse.earlier
        monkeypatch.setattr(reuse, "earlier", self._earlier)
        self.setattr = monkeypatch.setattr
        self.may_have = learned.may_have
        monkeypatch.setattr(learned, "may_have", self._may_have)
        self.select_small = indexbackend.select_small
        monkeypatch.setattr(indexbackend, "select_small", self._select_small)
        now = SimpleNamespace(submit=lambda call, *args: call(*args))
        monkeypatch.setattr(app, "certifier", now)

    # The product's surroundings.

    def _on_commit(self, _):
        if self.kill_at is not None:
            self.kill_at -= 1
            if self.kill_at < 0:
                self.kill_at = None
                raise Killed

    def _ir(self, job, admitted):
        rule = self._rule(job)
        if rule > 2:
            return self.resolve(job, admitted)
        if not (needle := NEEDLES[rule]):
            return indexbackend.ALL
        return json.dumps({"lit": needle.hex()})

    def _rule(self, job):
        return int(job.raw_yara.split("rule r", 1)[1][0])

    def _select(self, segments, ir, deadline):
        """The index: exact, but for the files a broken one loses. Any
        other question, as a canary's wider one, gets every file."""
        if self.slow and self.selecting:
            steps, self.slow = self.slow, None
            saved = self.selecting, self.blind, self.kill_at
            self.kill_at = None
            for name, a, b in steps:
                getattr(self, f"do_{name}")(a, b)
            self.selecting, self.blind, self.kill_at = saved
        ids = sorted({i for s in segments for i in s.ids})
        asked = json.loads(ir)
        if set(asked) != {"lit"}:
            return ids, True
        needle = bytes.fromhex(asked["lit"])
        found = {i for i in ids if needle in self.files[i].content}
        lost = {
            i for i in found if i % 2 and self.files[i].group in self.broken
        }
        if self.selecting:
            search, pin, inherited = self.selecting
            self.lost[search][pin] = inherited | lost
        return sorted(found - lost), True

    def _earlier(self, *args):
        left, kept = self.earlier(*args)
        self.counts["raw_reused"] += len(args[2]) - len(left)
        return left, kept

    def _may_have(self, *args):
        found = self.may_have(*args)
        self.counts["told"] += found is not None
        return found

    def _rows(self, sql, **params):
        with self.db.engine.connect() as conn:
            return conn.execute(text(sql), params).all()

    # The model.

    def reset(self):
        names = ", ".join(
            t.name
            for t in SQLModel.metadata.sorted_tables
            if t.name != "yaraxruleset"
        )
        with self.db.engine.begin() as conn:
            conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
        for group in GROUPS:
            self.db.register_active_agent(group, {}, [])
        self.db.set_config_key("Mquery", "query_allow_slow", "true")
        self._salt(1)
        shutil.rmtree(self.root / str(self.programs), ignore_errors=True)
        self.programs += 1
        self.dir = self.root / str(self.programs)
        self.dir.mkdir()
        self.files, self.jobs, self.held = {}, [], []
        self.segments = {group: [] for group in GROUPS}
        self.omitted = {group: [] for group in GROUPS}
        # The groups whose index loses files, now and in the last release.
        self.broken, self.was_broken = set(), set()
        # (job, group) -> pass -> the files it may have missed.
        self.lost = defaultdict(dict)
        self.selecting = None
        # Job -> the files of its scope when it was submitted.
        self.scopes = {}
        # Searches kept live once, and those a worker died on.
        self.lived, self.killed = set(), set()
        # Job -> the ledgers a miss had revoked when it began to select.
        self.began, self.checked = {}, set()
        # Passes that workers of two releases took part in.
        self.straddled = set()
        # Passes whose generation was deleted after they ended.
        self.unpinned = set()
        self.serial, self.days, self.settled = 0, 0, False
        self.slow = None
        self.now = int(time.time())
        self.log.clear()
        for number in range(2):  # A search needs an index in each group.
            self.do_stored(number, 1)
            self.do_publish(number, 0)

    def _salt(self, salt):
        for module in SALTED:
            module.INDEX_SALT = salt  # type: ignore

    def _active(self):
        return {i for i, f in self.files.items() if not f.retired}

    def _add(self, group, which, count, stored):
        entries, sources, contents = [], {}, []
        for i in range(count):
            self.serial += 1
            content = CONTENTS[(which + i) % len(CONTENTS)] % self.serial
            path = self.dir / f"f{self.serial}"
            if stored:
                digest = sha256(content).hexdigest()
                source, data = str(path), samples.encode(content)
                path = self.dir / samples.store_filename(digest, source)
                sources[str(path)] = source
            else:
                data = content
            with open(path, "wb") as f:
                f.write(data)
            entries.append(str(path))
            contents.append(content)
        ids = self.db.register_catalog_files(group, entries, sources)
        for id, path, content in zip(ids, entries, contents, strict=True):
            self.files[id] = SimpleNamespace(
                group=group,
                path=path,
                content=content,
                stored=stored,
                retired=False,
            )

    def _revoked(self):
        return {
            tuple(row)
            for row in self._rows(
                "SELECT plan_hash, engine_build_hash, translator_key,"
                " agent_group, index_salt FROM huntrevocation"
            )
        }

    def _expect(self, group, claim, blind):
        """Note what a select that runs now may take over from others."""
        ((seq, pin, attempt, *key),) = self._rows(
            "SELECT j.reuse_seq, j.pinned_ns, j.attempt_no, j.reuse_key,"
            " y.engine_build_hash, y.translator_key"
            " FROM job j JOIN yaraxjob y ON y.job_id = j.internal_id"
            " WHERE j.id = :id",
            id=claim.job.id,
        )
        search = claim.job.id, pin
        # Each attempt begins to select anew.
        if seq is None or self.began.get(search, [0])[0] != attempt:
            self.began[search] = attempt, self._revoked()
        if blind:
            return
        ledger = (*key, group, reuse.INDEX_SALT)
        inherited = self._inherited(ledger, self.began[search][1], seq)
        self.selecting = (claim.job.id, group), pin, inherited

    def _inherited(self, ledger, revoked, seq):
        """What the closed ranges of a ledger lost."""
        inherited = set()
        for id, its_pin, closed, *its_ledger in self._rows(
            "SELECT j.id, r.pinned_ns, r.closed_seq, r.plan_hash,"
            " r.engine_build_hash, r.translator_key, r.agent_group,"
            " r.index_salt FROM huntrange r"
            " JOIN job j ON j.internal_id = r.job_id WHERE r.closed"
        ):
            if (
                tuple(its_ledger) == ledger
                and ledger not in revoked
                and (seq is None or closed <= seq)
            ):
                inherited |= self.lost[id, ledger[3]].get(its_pin, set())
        return inherited

    def _select_small(self, session, group, scope, ir, pin, ledger, most):
        """The submission's own select. Its search has no id yet."""
        inherited = set()
        if ledger is not None:
            *key, seq = ledger
            ledger = (*key, group, reuse.INDEX_SALT)
            inherited = self._inherited(ledger, self._revoked(), seq)
            ledger = (*key, seq)
        self.selecting, slow = ((None, group), pin, inherited), self.slow
        self.slow = None  # Its steps would wait for the submission's locks.
        try:
            found = self.select_small(
                session, group, scope, ir, pin, ledger, most
            )
        finally:
            self.selecting, self.slow = None, slow
        if found is None:
            self.lost.pop((None, group), None)
        else:
            self.counts["admitted"] += 1
        return found

    def _run(self, group, claim, blind=False):
        self.blind = blind
        if claim.part == indexbackend.SELECT_PART:
            self._expect(group, claim, blind)
        try:
            tasks.run_claim(self.db, group, claim)
        except (RuntimeError, OSError, NoResultFound) as exc:
            # The worker loop logs these. NoResultFound: the search began
            # again since this worker took the step.
            self.counts[type(exc).__name__] += 1
        finally:
            self.blind, self.selecting = False, None

    def _killing(self, commits, action):
        self.kill_at = commits
        try:
            action()
        except Killed:
            self.counts["killed"] += 1
            self.db.engine.dispose()  # Its connections die with it.
        finally:
            self.kill_at = None

    # The steps. Each takes any two numbers, so a program stays valid
    # when steps are left out of it.

    def do_stored(self, a, b):
        self._add(GROUPS[a % 2], a, 1 + b % 4, True)

    def do_raw(self, a, b):
        self._add(GROUPS[a % 2], a, 1 + b % 2, False)

    def _pick(self, a, wanted=lambda f: True):
        found = [f for f in self.files.values() if wanted(f)]
        return found[a % len(found)] if found else None

    def do_readd(self, a, b):
        """The raw file changed and is added again."""
        if file := self._pick(a, lambda f: not f.stored and not f.retired):
            content = CONTENTS[b % len(CONTENTS)] % b
            with open(file.path, "wb") as f:
                f.write(content)
            (id,) = self.db.register_catalog_files(file.group, [file.path])
            self.files[id] = SimpleNamespace(
                **{**vars(file), "content": content}
            )
            file.retired = True

    def do_retire(self, a, b):
        if file := self._pick(a):
            self.db.retire_catalog_files([file.path])
            for other in self.files.values():
                other.retired |= other.path == file.path

    def do_publish(self, a, b):
        """A generation of the group, a few of the last files left out;
        merged into one segment or as one more."""
        group = GROUPS[a % 2]
        held = [i for s in self.segments[group] for i in s[1]]
        held += self.omitted[group]
        ids = [i for i, f in self.files.items() if f.group == group]
        ids = sorted(ids)[: max(len(ids) - b % 3, len(held))]
        if not ids:
            return
        if a // 2 % 2:
            parts = [(self._segment(ids), ids)]
            self.omitted[group] = []
        else:
            parts = list(self.segments[group])
            if len(ids) > len(held):
                new = ids[len(held) :]
                if a // 4 % 3 == 2 and len(new) > 1:  # Not indexed.
                    self.omitted[group].append(new.pop())
                parts.append((self._segment(new), new))
        self.segments[group] = parts
        self.db.publish_generation(
            group,
            ids[-1],
            [p for p, _ in parts],
            not_indexed=self.omitted[group],
        )
        if b % 2:
            unpinned = (
                "SELECT j.id, j.pinned_ns, j.status = 'processing' OR"
                " j.status = 'incomplete' AND j.retry_at IS NOT NULL OR"
                " j.status = 'done' AND"
                " (j.certificate IS NULL OR a.canary_attempts IS NOT NULL)"
                " AS early FROM job j JOIN jobagent a"
                " ON a.job_id = j.internal_id WHERE a.generation_id IS NULL"
            )
            before = {tuple(row) for row in self._rows(unpinned)}
            indexer.gc_generations(self.db, group, self.dir, 1)
            for id, pin, early in map(tuple, self._rows(unpinned)):
                if (id, pin, early) in before:
                    continue
                if early and id not in self.killed:
                    raise AssertionError(f"{id} lost its generation too soon")
                self.unpinned.add((id, pin))

    def _segment(self, ids):
        self.serial += 1
        path = self.dir / f"s{self.serial}"
        path.write_text(json.dumps(ids))
        return path

    def do_submit(self, a, b):
        rule = (0, 0, 1, 2, 3, 3, 4)[a % 7]
        meta = 'meta: v = "2" ' if b % 5 == 0 else ""
        needle = NEEDLES[rule]
        body = "condition: filesize > 0" if rule == 2 else "condition: false"
        if needle:
            body = f'strings: $a = "{needle.decode()}" condition: $a'
        if rule > 2:
            digest = md5(self._pick(b).content).hexdigest()
            body += f' or hash.md5(0, filesize) == "{digest}"'
        # Every other search that is small enough selects as it is submitted.
        self.setattr(dbmodule, "ADMIT_FILES", b // 5 % 2 * 9 - 1)
        revoked = self._revoked()
        self.jobs.append(
            self.hunt.submit(
                f'import "hash" rule r{rule} {{ {meta}{body} }}',
                full_run=b % 7 == 0,
            )
        )
        self.scopes[self.jobs[-1]] = self._active()
        for group in GROUPS:
            if (lost := self.lost.pop((None, group), None)) is not None:
                self.lost[self.jobs[-1], group] = lost
                self.began[self.jobs[-1], *lost] = 1, revoked

    def _lease(self, a):
        for group in (GROUPS[a % 2], GROUPS[(a + 1) % 2]):
            if claim := self.db.lease(group):
                return group, claim
        return None

    def do_work(self, a, b):
        for _ in range(1 + b % 3):
            if leased := self._lease(a):
                self._run(*leased)

    def do_drain(self, a, b):
        for _ in range(2000):
            if not (leased := self._lease(a)):
                return
            self._run(*leased)
        raise AssertionError("the queue never drains")

    def do_hold(self, a, b):
        if leased := self._lease(a):
            self.held.append(leased)

    def do_late(self, a, b):
        """A worker that was leased a step long ago runs it."""
        if self.held:
            self._run(*self.held.pop(a % len(self.held)))

    def _straddles(self, job_id):
        """Workers of two releases take part in the search's pass."""
        self.straddled |= {
            tuple(row)
            for row in self._rows(
                "SELECT id, pinned_ns FROM job"
                " WHERE id = :id AND status <> 'done'",
                id=job_id,
            )
        }

    def do_older(self, a, b):
        """A worker of the release before the last upgrade runs a step."""
        salt, broken = reuse.INDEX_SALT, self.broken
        if salt > 1 and (leased := self._lease(a)):
            self._salt(salt - 1)
            self.broken = self.was_broken
            self.slow = None  # Its steps would run in the old release.
            self._straddles(leased[1].job.id)
            leased[1].job.learns = None  # It knows nothing of values.
            self._run(*leased)
            self._salt(salt)
            self.broken = broken

    def do_crash(self, a, b):
        if leased := self._lease(a):
            self.killed.add(leased[1].job.id)
            self._killing(b % 12, lambda: self._run(*leased))

    def do_expire(self, a, b):
        """Every lease runs out; or a day goes by, and due retries start."""
        self.days += 1 - b % 2
        later = 100 if b % 2 else 100_000 * self.days
        self.db.watch_searches(self.now + later)

    def do_blind(self, a, b):
        if leased := self._lease(a):
            self._run(*leased, blind=True)

    def do_keep(self, a, b):
        if self.jobs:
            with suppress(app.HTTPException):
                job_id = self.jobs[a % len(self.jobs)]
                app.job_keep_live(job_id, b % 5 != 0, app.User(None), None)
                if b % 5:
                    self.scopes.pop(job_id, None)  # Its passes move it.
                    self.lived.add(job_id)

    def do_cancel(self, a, b):
        if self.jobs:
            self.db.cancel_job(self.jobs[a % len(self.jobs)])

    def do_slow(self, a, b):
        """Two steps of others run while the next select reads the index."""
        names = [n for n in STEPS if n not in ("slow", "older", "upgrade")]
        self.slow = [
            (names[a % len(names)], a // 20, b),
            (names[b % len(names)], b // 20, a),
        ]

    def do_config(self, a, b):
        """A setting the verdicts may depend on changes: another plan."""
        self.db.set_config_key("soak", "setting", str(b % 3))

    def do_lose(self, a, b):
        self.broken.add(GROUPS[a % 2])

    def do_repair(self, a, b):
        self.broken.discard(GROUPS[a % 2])

    def do_upgrade(self, a, b):
        """A release that fixes the index and says so."""
        for job_id in self.jobs:
            self._straddles(job_id)
        self.was_broken, self.broken = self.broken, set()
        self._salt(reuse.INDEX_SALT + 1)

    def do_canary(self, a, b):
        group = GROUPS[a % 2]
        if b % 4 == 0:
            self._killing(b // 4 % 4, lambda: huntcanary._tick(self.db, group))
        else:
            huntcanary._tick(self.db, group)

    # The checks.

    def check(self):
        for record in self.log.records:
            if record.getMessage().startswith(SWALLOWED):
                raise AssertionError(f"swallowed: {record.exc_text}")
        done = self._rows(
            "SELECT id, internal_id, pinned_ns, raw_yara, files_matched"
            " FROM job WHERE status = 'done'"
        )
        for job in done:
            if (job.id, job.pinned_ns) in self.checked:
                continue
            self.checked.add((job.id, job.pinned_ns))
            self.counts["checked"] += 1
            self._check_search(job)
        places = self._rows(
            "SELECT closed_seq FROM huntrange WHERE closed"
            " UNION ALL SELECT seq FROM huntrevocation"
        )
        if len(set(places)) != len(places):
            raise AssertionError(f"places taken twice: {sorted(places)}")
        if lost := self._rows(
            "SELECT j.id FROM job j"
            " CROSS JOIN LATERAL json_each(j.certificate->'canary') c"
            " WHERE c.value->>'reason' = 'pinned generation is gone'"
        ):
            raise AssertionError(f"audits lost their generation: {lost}")
        # A miss a canary has on record revoked the ledger it found it in.
        if unrevoked := self._rows(
            "SELECT j.id, c.key FROM job j"
            " JOIN yaraxjob y ON y.job_id = j.internal_id"
            " CROSS JOIN LATERAL json_each(j.certificate->'canary') c"
            " WHERE c.value->>'status' = 'miss' AND y.plan_hash IS NOT NULL"
            " AND NOT EXISTS (SELECT 1 FROM huntrevocation v"
            "  WHERE v.plan_hash = y.plan_hash AND v.agent_group = c.key"
            "  AND v.index_salt = (c.value->>'index_salt')::int)"
        ):
            raise AssertionError(f"misses not revoked: {unrevoked}")

    def _check_search(self, job):
        needle = NEEDLES[self._rule(job)]
        rows = {
            row.id: row
            for row in self._rows(
                "SELECT c.id, g.name, a.start_id IS NOT NULL AS live,"
                # A search kept live, once, forgot matches of retired files.
                " NOT :lived OR c.retired_ns IS NULL AS kept FROM catalogfile c"
                " JOIN agentgroup g ON g.name = c.agent_group"
                " JOIN jobagent a ON a.agent_id = g.id AND a.job_id = :job"
                " WHERE c.id <= a.tail_watermark AND"
                " (c.retired_ns IS NULL OR c.retired_ns > :pin)",
                job=job.internal_id,
                pin=job.pinned_ns,
                lived=job.id in self.lived,
            )
        }
        kept = {id for id in rows if rows[id].kept}
        if self.settled and any(row.live for row in rows.values()):
            self.scopes[job.id] = self._active()
        if job.id in self.scopes and kept != self.scopes[job.id]:
            raise AssertionError(f"scope: {kept ^ self.scopes[job.id]}")
        found = [
            row[0]
            for row in self._rows(
                "SELECT catalog_file_id FROM match WHERE job_id = :job",
                job=job.internal_id,
            )
        ]

        hits = {
            id
            for id in rows
            if (needle is not None and needle in self.files[id].content)
            or md5(self.files[id].content).hexdigest() in job.raw_yara
        }
        must = kept & hits
        excused = set().union(
            *(
                ids
                for group in GROUPS
                for ids in self.lost[job.id, group].values()
            )
        )
        lost = must - set(found) - excused
        wrong = {
            "missed": lost,
            "extra": set(found) - hits,
            "twice": len(found) - len(set(found)),
            "miscounted": job.files_matched - len(found),
        }
        if wrong := {k: v for k, v in wrong.items() if v}:
            raise AssertionError(f"search {self.jobs.index(job.id)}: {wrong}")
        if (must - set(found)) - lost:
            self.counts["excused"] += 1
        if (job.id, job.pinned_ns) in self.unpinned:
            return  # A certificate is replayed on the generation.
        with self.db.session() as session:
            if not huntcertificate.verify(session, job.id):
                certificate = self._rows(
                    "SELECT certificate FROM job WHERE id = :id", id=job.id
                )[0][0]
                # None when a worker was killed before it wrote one. After
                # an upgrade, one that does not know the old salt's ranges
                # says so.
                if (
                    job.id not in self.killed
                    if certificate is None
                    else certificate["coverage_ok"]
                    or (job.id, job.pinned_ns) not in self.straddled
                ):
                    raise AssertionError(
                        f"certificate does not hold: {certificate}"
                    )

    def _audit(self):
        for _ in range(200):
            if not self._rows(
                "SELECT 1 FROM jobagent WHERE canary_attempts IS NOT NULL"
            ):
                return
            for group in GROUPS:
                huntcanary._tick(self.db, group)
        raise AssertionError("an audit never ends")

    def finish(self):
        """Whatever happened, all searches end, and new ones, with and
        without the ledger, find what the model has."""
        self._audit()  # A mended index can't show what it lost.
        self.broken.clear()
        self.slow = None
        for number in range(2):
            self.do_publish(number, 0)
        for _ in range(20):
            self.do_expire(0, 0)
            self.do_drain(0, 0)
            self._audit()
            self.check()
            if not self._rows(
                "SELECT id FROM job WHERE status IN ('new', 'processing')"
                " OR status = 'incomplete' AND retry_at IS NOT NULL"
            ):
                break
        else:
            raise AssertionError("a search never ends")
        for rule in 0, 2, 3, 4:
            self.do_submit(rule, 1)
            self.do_submit(rule, 7)
        self.do_drain(0, 0)
        self._audit()
        # The last word on every search, however long ago it ended.
        self.checked.clear()
        self.settled = True
        self.check()
        for job_id in self.jobs[-8:]:
            if self.db.get_job(job_id).status.value != "done":
                raise AssertionError(
                    f"no end: {self.db.get_job(job_id).error}"
                )
        reused = self._rows("SELECT sum(candidates_reused) FROM job")[0][0]
        self.counts["programs"] += 1
        self.counts["reused"] += int(reused or 0)
        self.counts["revoked"] += len(self._revoked())

    def run(self, program):
        self.reset()
        for name, a, b in program:
            self.now += 1
            getattr(self, f"do_{name}")(a, b)
            self.check()
        self.finish()

    def fails(self, program):
        try:
            self.run(program)
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"
        return None

    def shrink(self, program, why):
        """Leave out runs of steps, long ones first, while it fails in
        the same way."""

        def kind(why):
            return why and re.sub(r"\d+", "", why)[:40]

        size = len(program) // 2
        while size:
            start = 0
            while start < len(program):
                shorter = program[:start] + program[start + size :]
                if kind(self.fails(shorter)) == kind(why):
                    program = shorter
                else:
                    start += size
            size //= 2
        return program


def program(seed):
    rng = random.Random(seed)
    # Each program leaves some steps out and leans towards others.
    odds = [n * rng.choice((0, 1, 1, 6)) for n in STEPS.values()]
    names = rng.choices(list(STEPS), odds, k=rng.randint(10, 90))
    return [[name, rng.randrange(420), rng.randrange(420)] for name in names]


@pytest.fixture
def soak(ursadb_hunt, fake_ursadb, monkeypatch, tmp_path, caplog):  # noqa: F811
    return Soak(ursadb_hunt, fake_ursadb, monkeypatch, tmp_path, caplog)


def test_searches_find_what_the_model_has(soak):
    if given := os.environ.get("MQUERY_SOAK_PROGRAM"):
        soak.run(json.loads(given))
        return
    seed = int(os.environ.get("MQUERY_SOAK_SEED", "0"))
    seconds = float(os.environ.get("MQUERY_SOAK_SECONDS", "0"))
    end, last = time.monotonic() + seconds, seed + 40
    while time.monotonic() < end if seconds else seed < last:
        # Every other program has only slow batches, which are shared.
        soak.setattr(tasks, "SHARE_AFTER", 60 * (seed % 2))
        if why := soak.fails(program(seed)):
            short = soak.shrink(program(seed), why)
            pytest.fail(
                f"seed {seed}: {why}\nshortest: {soak.fails(short)}\n"
                f"MQUERY_SOAK_PROGRAM='{json.dumps(short)}'"
            )
        seed += 1
        if seed % 100 == 0:
            print(time.strftime("%F %T"), seed, dict(soak.counts), flush=True)
    print(dict(soak.counts))
    if seconds:
        return
    # The runs did reach what they are for.
    assert soak.counts["reused"] and soak.counts["revoked"]
    assert soak.counts["excused"] and soak.counts["killed"]
    assert soak.counts["admitted"] and soak.counts["raw_reused"]
    assert soak.counts["told"]
