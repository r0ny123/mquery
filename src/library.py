"""Rule library: livehunt rule sets imported from files or synced from git
sources, with their history.

A source is an https URL of a git repository on a public host (checked as
a webhook's, see webhooks.py), a branch or commit, and a path glob
(fnmatch: `*` matches `/` too). The daemon syncs it on its interval or
when asked: it fetches the tip shallowly into a fresh bare repository
under library.cache_dir, within library.max_bytes and fetch_timeout, and
reads the matching files from git's object store. Nothing is checked out,
so no hook, filter, LFS or submodule runs, and symlinks are skipped. git
runs with no user or system config and a clean environment.

Each file is the rule set "<source>/<path>". The ones whose source
changed are saved as one livehunt version (see livehunt.save_rules), so
livehunt matches them in new files from then on. A file that is empty or
that YARA-X rejects only fails itself; those gone upstream are deleted.

The daemon also searches the corpus once for each library rule set whose
source it has not searched yet, however it changed: a sync, an import or
a livehunt edit. A metadata-only edit takes over the last search's
results (see reuse.py), so it scans nothing.
"""

import difflib
import hashlib
import logging
import os
import resource
import signal
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatch
from threading import Event, Timer
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    List,
    Optional,
    Tuple,
    TypeVar,
)
from urllib.parse import urlsplit

from sqlalchemy import text
from sqlmodel import select

from . import admission, livehunt, translator, webhooks
from .config import app_config
from .models.library import LibrarySearch, LibrarySource
from .schema import MAX_RULE_BYTES

LOCK = 0x4C494252  # "LIBR"; with a source's id, 0 for searches, -1 imports.
# Larger files are skipped, as a livehunt rule set is.
MAX_FILE = MAX_RULE_BYTES
MAX_FILES = 10000
# Protocols git may use (GIT_ALLOW_PROTOCOL).
PROTOCOLS = "https"
GIT_MEMORY = 1 << 30
# The only variables git gets from the environment.
ENV = (
    "PATH HTTPS_PROXY https_proxy NO_PROXY no_proxy SSL_CERT_FILE"
    " SSL_CERT_DIR CURL_CA_BUNDLE GIT_SSL_CAINFO"
).split()
POLL = 10.0
# Certifies the searches that are done when _search returns, meanwhile.
certifier = ThreadPoolExecutor(1)
_T = TypeVar("_T")


class SourceError(ValueError):
    """A problem with a source. Its message is a fixed reason, safe to show
    to the user; the details are in the log."""


def check_url(url: str) -> List[str]:
    """The git options that pin `url`'s host to its addresses, which must
    be public as a webhook's. ValueError if not."""
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme != "https" or not host or parts.username:
        raise SourceError("A source must be an https://host/... URL")
    port = parts.port or 443
    try:
        addresses = sorted(set(webhooks._addresses(host, port)))
    except ValueError:
        raise SourceError("Its host does not resolve or is not public")
    pinned = ",".join(f"[{a}]" if ":" in a else a for a in addresses)
    return ["-c", f"http.curloptResolve={host}:{port}:{pinned}"]


def _limits() -> None:
    size = app_config.library.max_bytes
    resource.setrlimit(resource.RLIMIT_AS, (GIT_MEMORY, GIT_MEMORY))
    resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))
    # A write past the limit fails with "File too large".
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)


def _git(repo: str, args: List[str], **run: Any) -> subprocess.Popen:
    env = {k: v for k, v in os.environ.items() if k in ENV}
    env.update(
        HOME=os.path.dirname(repo),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL=PROTOCOLS,
    )
    safe = (
        "core.hooksPath=/dev/null",
        "http.followRedirects=false",
        # One pack, never loose objects, so RLIMIT_FSIZE caps the fetch.
        "fetch.unpackLimit=1",
        "core.bigFileThreshold=1m",
        "pack.threads=1",
    )
    return subprocess.Popen(
        ["git", f"--git-dir={repo}", *(x for c in safe for x in ("-c", c))]
        + args,
        env=env,
        preexec_fn=_limits,
        **run,
    )


def _run(repo: str, args: List[str]) -> bytes:
    proc = _git(repo, args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, errors = proc.communicate(
            timeout=app_config.library.fetch_timeout
        )
    except subprocess.TimeoutExpired:
        raise SourceError("git went over library.fetch_timeout") from None
    finally:
        proc.kill()
        proc.wait()
    if b"File too large" in errors:
        raise SourceError("The fetch went over library.max_bytes")
    if proc.returncode:
        logging.warning("git %s: %s", args[0], errors[-2000:])
        raise SourceError("git failed, see the daemon's log")
    return out


def fetch(repo: str, url: str, branch: str, pin: List[str]) -> str:
    """Fetch the tip of `branch` into a new bare repository `repo`. Gives
    the commit."""
    _run(repo, ["init", "-q", "--bare", "--template="])
    _run(
        repo,
        [*pin, "fetch", "-q", "--depth=1", "--no-tags"]
        + ["--no-recurse-submodules", "--end-of-options", url, branch],
    )
    return _run(repo, ["rev-parse", "FETCH_HEAD^{commit}"]).decode().strip()


def files(
    repo: str, commit: str, glob: str
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """The regular files of `commit` that match `glob`, by path, and the
    ones skipped, with why. SourceError if they are too many or too big, or
    git fails."""
    wanted, skipped = [], {}
    listed = _run(repo, ["ls-tree", "-r", "-z", "--long", commit])
    for line in filter(None, listed.split(b"\0")):
        meta, raw_path = line.split(b"\t", 1)
        mode, _, sha, size = meta.split()
        path = raw_path.decode(errors="replace")
        if not fnmatch(path, glob):
            continue
        if mode not in (b"100644", b"100755"):
            skipped[path] = "not a regular file"
        elif int(size) > MAX_FILE:
            skipped[path] = f"over {MAX_FILE} bytes"
        else:
            wanted.append((path, sha, int(size)))
    if len(wanted) > MAX_FILES:
        raise SourceError(f"Over {MAX_FILES} files match")
    if sum(size for *_, size in wanted) > app_config.library.max_bytes:
        raise SourceError("The files that match go over library.max_bytes")
    found = {}
    with tempfile.TemporaryFile() as shas:
        shas.write(b"".join(sha + b"\n" for _, sha, _ in wanted))
        shas.seek(0)
        proc = _git(repo, ["cat-file", "--batch"], stdin=shas, stdout=-1)
        # A git that stalls is killed, and the reads below see it end.
        expired = Event()

        def expire() -> None:
            expired.set()
            proc.kill()

        deadline = Timer(app_config.library.fetch_timeout, expire)
        deadline.start()
        try:
            assert proc.stdout is not None
            for path, sha, size in wanted:
                head = proc.stdout.readline().split()
                body = proc.stdout.read(size + 1)
                if head != [sha, b"blob", str(size).encode()] or (
                    len(body) != size + 1
                ):
                    if expired.is_set():
                        raise SourceError(
                            "git went over library.fetch_timeout"
                        )
                    raise SourceError("git failed, see the daemon's log")
                body = body[:size]
                try:
                    found[path] = body.decode()
                except UnicodeDecodeError:
                    skipped[path] = "not UTF-8 text"
        finally:
            deadline.cancel()
            proc.kill()
            proc.wait()
    return found, skipped


def _locked(db: Any, key: int, run: Callable[[], _T]) -> Optional[_T]:
    """run() under the library's advisory lock `key`, or None if another
    process holds it."""
    keys = {"k": LOCK, "id": key}
    with db.engine.connect() as lock:
        if not lock.execute(
            text("SELECT pg_try_advisory_lock(:k, :id)"), keys
        ).scalar_one():
            return None
        try:
            return run()
        finally:
            lock.execute(text("SELECT pg_advisory_unlock(:k, :id)"), keys)


def reserved(db: Any, names: Iterable[str]) -> Dict[str, str]:
    """Why each of `names` is kept for a git source's rule sets, if it is."""
    with db.session() as session:
        sources = session.exec(select(LibrarySource.name)).all()
    return {
        name: f"Names under {source}/ are the source {source}'s"
        for name in names
        for source in sources
        if name.startswith(f"{source}/")
    }


def save(
    db: Any,
    sources: Dict[str, str],
    actor: str,
    tags: Optional[List[str]] = None,
    origin: Optional[LibrarySource] = None,
    owner: Optional[str] = None,
    kept: Collection[str] = (),
) -> Dict[str, Any]:
    """Save rule set sources by name as one livehunt version, those whose
    source (or tags) changed. With `owner`, a name another user's rule set
    has fails. With `origin`, the source's rule sets that are not in
    `sources` or `kept` are deleted."""
    current = livehunt.list_rules(db)["rules"]
    by_name = {r["name"]: r for r in current}
    own = {"id": origin.id, "name": origin.name} if origin else {}
    changes: List[Dict[str, Any]] = []
    names: List[str] = []
    failed: Dict[str, str] = {}
    held = {} if origin else reserved(db, sources)
    for name, raw in sorted(sources.items()):
        old = by_name.get(name)
        why = held.get(name)
        if why or not raw.strip():
            failed[name] = why or "Empty YARA rule source"
            continue
        if old is None:
            change = dict(name=name, raw_yara=raw, tags=tags)
        elif origin and old.get("source") != own:
            failed[name] = "A rule set of another source has this name"
            continue
        elif owner is not None and old["owner"] != owner:
            failed[name] = "A rule set of another user has this name"
            continue
        else:
            changed = old["raw_yara"] != raw
            retag = tags is not None and old.get("tags") != sorted(set(tags))
            if not (changed or retag or old.get("source") is None):
                continue
            change = dict(rule_id=old["id"], tags=tags)
            change["raw_yara"] = raw if changed else None
        changes.append(dict(change, source=own or {"import": actor}))
        names.append(name)
    for rule in current if origin else ():
        if rule.get("source") != own or rule["name"] in kept:
            continue
        if rule["name"] not in sources:
            changes.append(dict(rule_id=rule["id"], delete=True))
            names.append(rule["name"])
    rejected: Dict[int, str] = {}
    entries, version = livehunt.save_rules(db, changes, actor, rejected)
    failed.update({names[i]: error for i, error in rejected.items()})
    deleted = [i for i in entries if changes[i].get("delete")]
    return dict(
        version=version,
        changed=[names[i] for i in entries if i not in deleted],
        removed=[names[i] for i in deleted],
        failed=failed,
    )


def import_rules(
    db: Any,
    sources: Dict[str, str],
    actor: str,
    tags: Optional[List[str]],
    owner: Optional[str],
) -> Optional[Dict[str, Any]]:
    """save() of an import by `owner` (None for an admin), or None while
    another import runs."""
    return _locked(db, -1, lambda: save(db, sources, actor, tags, owner=owner))


def _search(db: Any, rule: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """Search the corpus for a rule set: the job, or None and why not
    (nothing if it may work later)."""
    admitted = admission.admit_quietly(db, rule["raw_yara"])
    if admitted.unavailable:
        return None, ""
    if admitted.ruleset_id is None or admitted.error or admitted.too_slow:
        return None, f"YARA-X: {admitted.error or admitted.too_slow}"
    plan = translator.plan(admitted)
    if plan.slow_rules() and not db.told(plan.columns["translation"]):
        return None, "It needs a full scan: search it by hand"
    try:
        job = db.create_search_task(
            rule["name"],
            rule["owner"],
            rule["raw_yara"],
            0,
            f"library:{rule['id']}",
            db.get_active_agents(),
            plan.query,
            [],
            yarax_ruleset=admitted.ruleset_id,
            yarax_translator=plan.columns,
            lane=None,
            # Selects here: a collection's rules come faster than workers
            # select, and the searches of others would wait behind them.
            later=certifier.submit,
        )
    except Exception:
        logging.exception("Library search of %s", rule["name"])
        return None, ""
    return job, ""


def search_pending(db: Any) -> bool:
    """Search the corpus for each enabled library rule set whose source
    has no search yet. False if some could not be searched for now."""
    if not db.get_active_agents():
        return False
    with db.session() as session:
        latest = livehunt._latest(session)
        rules = (latest.rules if latest else {}).values()
        done = dict(
            session.exec(
                select(LibrarySearch.rule_id, LibrarySearch.source_sha)
            ).all()
        )
    complete = True
    for rule in rules:
        sha = hashlib.sha256(rule["raw_yara"].encode()).hexdigest()
        if not rule.get("source") or not rule["enabled"]:
            continue
        if done.get(rule["id"]) == sha:
            continue
        job, why = _search(db, rule)
        if job is None and not why:
            complete = False
            continue
        with db.session() as session:
            session.merge(
                LibrarySearch(
                    rule_id=rule["id"], source_sha=sha, job=job, note=why
                )
            )
            session.commit()
    return complete


def add_source(db: Any, owner: str, **fields: Any) -> int:
    """Add a git source; the daemon syncs it right away."""
    check_url(fields["url"])
    prefix = f"{fields['name']}/"
    if any(
        r["name"].startswith(prefix) for r in livehunt.list_rules(db)["rules"]
    ):
        raise SourceError(f"Rule sets named {prefix}... exist already")
    with db.session() as session:
        source = LibrarySource(owner=owner, **fields)
        session.add(source)
        session.commit()
        assert source.id is not None
        return source.id


def _delete_source(db: Any, source_id: int) -> bool:
    with db.session() as session:
        source = session.get(LibrarySource, source_id)
        if source is not None:
            save(db, {}, source.owner, origin=source)
            session.delete(source)
            session.commit()
    return True


def edit_source(db: Any, source_id: int, delete: bool = False) -> None:
    """Have a git source synced soon, or delete it and its rule sets.
    KeyError if there is none, SourceError if a delete finds it syncing."""
    with db.session() as session:
        source = session.get(LibrarySource, source_id)
        if source is None:
            raise KeyError(source_id)
        if not delete:
            source.synced = 0
            session.commit()
            return
    if not _locked(db, source_id, lambda: _delete_source(db, source_id)):
        raise SourceError("The source is syncing, try again shortly")


def sync(db: Any, source_id: int) -> Optional[Dict[str, Any]]:
    """Sync a source now and keep its report, or None if another process
    syncs it."""
    return _locked(db, source_id, lambda: _sync(db, source_id))


def _sync(db: Any, source_id: int) -> Dict[str, Any]:
    with db.session() as session:
        source = session.get_one(LibrarySource, source_id)
        # A sync asked for from now on is not lost to this one's end.
        source.synced = db.now()
        session.commit()
        session.refresh(source)
        session.expunge(source)
    cache = app_config.library.cache_dir or None
    try:
        pin = check_url(source.url)
        with tempfile.TemporaryDirectory(dir=cache, prefix="sync-") as tmp:
            repo = os.path.join(tmp, "repo.git")
            commit = fetch(repo, source.url, source.branch, pin)
            found, skipped = files(repo, commit, source.glob)
        named = {f"{source.name}/{p}": raw for p, raw in found.items()}
        # A file skipped now keeps the rule set it had: it is not gone.
        kept = {f"{source.name}/{p}".strip() for p in skipped}
        report = save(db, named, source.owner, origin=source, kept=kept)
        report.update(commit=commit, skipped=skipped)
    except Exception as exc:
        logging.exception("Library sync of %s", source.name)
        # Only a fixed reason goes in the report; the rest is in the log.
        why = exc.args[0] if isinstance(exc, SourceError) else "See the log"
        commit, report = source.commit, {"error": f"The sync failed: {why}"}
    with db.session() as session:
        stored = session.get(LibrarySource, source_id)
        if stored is not None:  # Not deleted meanwhile.
            stored.commit, stored.report = commit, report
            session.commit()
    return report


def due(db: Any) -> List[int]:
    """Sources asked to sync, or whose interval passed since their last."""
    with db.session() as session:
        return list(
            session.exec(
                select(LibrarySource.id).where(
                    text(
                        "synced = 0 OR interval > 0 AND synced + interval"
                        " <= CAST(EXTRACT(EPOCH FROM now()) AS BIGINT)"
                    )
                )
            ).all()
        )


def serve(db: Any, stop: Event) -> None:
    """The daemon's loop: due syncs, then the searches of a new version,
    again each round while some wait for a better time."""
    searched = None
    while not stop.wait(POLL):
        try:
            for source_id in due(db):
                sync(db, source_id)
            with db.session() as session:
                version = session.execute(
                    text("SELECT max(version) FROM livehuntversion")
                ).scalar_one()
            if version != searched and _locked(
                db, 0, lambda: search_pending(db)
            ):
                searched = version
        except Exception:
            logging.exception("Library loop failed")


def listing(db: Any, owner: Optional[str], admin: bool) -> Dict[str, Any]:
    """The rule sets (only `owner`'s, if given) without their sources,
    each with its search, and for an admin the git sources."""
    rules = livehunt.list_rules(db, owner)
    with db.session() as session:
        searches = {
            s.rule_id: s.model_dump(include={"job", "note"})
            for s in session.exec(select(LibrarySearch)).all()
        }
        listed: Dict[str, Any] = {
            "ruleset_version": rules["ruleset_version"],
            "rules": [
                {k: v for k, v in r.items() if k != "raw_yara"}
                | {"search": searches.get(r["id"])}
                for r in rules["rules"]
            ],
        }
        if admin:
            sources = session.exec(select(LibrarySource)).all()
            listed["sources"] = [s.model_dump() for s in sources]
        return listed


def log(db: Any, rule_id: int) -> List[Dict[str, Any]]:
    """Each version that changed the rule set: when, who saved it, the
    rule set then (None once deleted), and the diff of its source."""
    with db.session() as session:
        rows = session.execute(
            text(
                "SELECT v.version, v.created, j.rule_author, v.rules -> :id"
                " FROM livehuntversion v JOIN job j"
                " ON j.internal_id = v.job_id"
                " WHERE v.version >= :first ORDER BY v.version"
            ),
            {"id": str(rule_id), "first": rule_id},
        ).all()
    events: List[Dict[str, Any]] = []
    last: Optional[Dict[str, Any]] = None
    for version, created, actor, entry in rows:
        if entry == last or last is None and entry is None:
            continue
        before = (last or {}).get("raw_yara", "")
        after = (entry or {}).get("raw_yara", "")
        diff = difflib.unified_diff(
            before.splitlines(True), after.splitlines(True), "before", "after"
        )
        events.append(
            dict(
                version=version,
                created=created,
                actor=actor,
                rule=entry and livehunt.public(entry),
                diff="".join(diff),
            )
        )
        if entry is None:
            break
        last = entry
    return events
