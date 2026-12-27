"""Webhooks: a JSON POST of new matches, through an outbox.

Each POST is a row of WebhookOutbox, written in the transaction that
records its matches: a livehunt step's, or the end of a pass of a search
kept live (done, incomplete or cancelled). One POST per step or pass (up
to CHUNK matches each) keeps a busy hunt from sending a request per file.

The daemon's sender claims a due row (moving its next try LEASE ahead),
commits, POSTs it and then records the outcome, so delivery is at least
once: a crash after the receiver took a POST and before the outcome is
recorded sends it again after LEASE, with the same Idempotency-Key
header (and "key" in the body). A receiver that drops keys it has seen
gets each match once.

With webhook.secret_file set, X-Mquery-Signature is "sha256=" and the
hex HMAC-SHA256 of the exact body bytes under the secret: a receiver
computes it over the raw bytes it got, before parsing them, and compares
with hmac.compare_digest. Without a secret there is no such header.

Webhooks reach only public addresses, checked when a URL is set and
again at each POST, which connects to the address checked, unless
webhook.allow_private_networks is set. Redirects are not followed and
the response body is not read.
"""

import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import secrets
import socket
import ssl
from threading import Event, Timer
from time import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

from sqlalchemy import delete, text, update
from sqlmodel import Session, col, select

from .config import app_config, webhook_target
from .lib.paths import display_path
from .models.generation import CatalogFile
from .models.job import Job
from .models.match import Match
from .models.webhook import WebhookOutbox

CHUNK = 500
# Seconds one POST may take in all: connect, TLS, request and status.
TIMEOUT = 10
# A claimed row is tried again after this, if its sender died.
LEASE = 6 * TIMEOUT
# Seconds between tries of a URL grow to this.
MAX_BACKOFF = 120
# Rows not sent this long after they were written are given up; all rows
# go after twice as long, so the table holds two weeks of POSTs at most.
KEEP = 7 * 86400
POLL = 1.0


def origin(url: str) -> str:
    """The scheme and host of `url`, which is all that is ever shown of
    it: its path may be a credential."""
    try:
        scheme, host, port, _ = webhook_target(url)
    except ValueError:
        return "(invalid URL)"
    return f"{scheme}://{host}:{port}"


def _addresses(host: str, port: int) -> List[str]:
    """The addresses of `host`, all public unless private networks are
    allowed. ValueError otherwise."""
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Cannot resolve {host}") from exc
    addresses = [str(info[4][0]) for info in found]
    if not app_config.webhook.allow_private_networks and not all(
        map(_public, addresses)
    ):
        raise ValueError(f"{host} is not a public address")
    return addresses


# IPv6 prefixes (above the low 32 bits) that carry an IPv4 address:
# IPv4-compatible ::/96, IPv4-mapped ::ffff:0:0/96 and NAT64 64:ff9b::/96.
_EMBEDS_V4 = (0, 0xFFFF, 0x64FF9B << 64)
_RELAY = ipaddress.ip_network("192.88.99.0/24")  # 6to4 relays.


def _public(address: str) -> bool:
    ip: Any = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6 and ip.is_site_local:
        return False
    if ip.version == 6 and int(ip) >> 32 in _EMBEDS_V4:
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast and ip not in _RELAY


def check_url(url: Optional[str]) -> Optional[str]:
    """`url` if it is an http(s) URL of a public host; ValueError says
    why not. Empty: none."""
    if url:
        _, host, port, _ = webhook_target(url)
        _addresses(host, port)
    return url


def _secret() -> bytes:
    path = app_config.webhook.secret_file
    if not path:
        return b""
    with open(path, "rb") as f:
        return f.read().rstrip(b"\r\n")


def enqueue(
    session: Session,
    url: Optional[str],
    source: str,
    title: str,
    matches: Sequence[Any] = (),
    gone: Sequence[str] = (),
) -> None:
    """Write the POSTs of `matches` (rows of id, file and rules) and the
    paths `gone` to `url`, or to the default one."""
    url = url or app_config.webhook.url
    if not url or not (matches or gone):
        return
    now = int(time())
    for start in range(0, max(len(matches), 1), CHUNK):
        part = matches[start : start + CHUNK]
        lost = gone if not start else ()
        text = f"mquery: {len(part)} new matches for {title}"
        key = secrets.token_hex(16)
        body = {
            "key": key,
            "source": source,
            "text": text + (f", {len(lost)} gone" if lost else ""),
            "matches": [
                {"id": i, "file": display_path(file), "rules": rules}
                for i, file, rules in part
            ],
            "gone": list(lost),
        }
        session.add(
            WebhookOutbox(
                source=source,
                url=url,
                key=key,
                body=json.dumps(body),
                created=now,
                next_try=now,
            )
        )


def enqueue_pass(
    session: Session, job: Job, gone: Iterable[int] = (), new: bool = True
) -> None:
    """The POSTs of a pass of a search kept live: its new matches (or
    none, not `new`) and the files of the catalog ids `gone`, but those
    the pass posted already (Job.diff_sent): a pass that runs again from
    its floor finds them again."""
    sent = set(job.diff_sent or [])
    rows: List[Any] = []
    if new:
        query = (
            select(Match.id, Match.file, Match.matches, Match.catalog_file_id)
            .where(Match.job_id == job.internal_id)
            .where(col(Match.id) > (job.diff_mark or 0))
            .order_by(col(Match.id))
        )
        rows = [r for r in session.exec(query) if r[3] not in sent]
    lost = sorted(i for i in set(gone) if -i not in sent)
    paths = session.exec(
        select(CatalogFile.path).where(col(CatalogFile.id).in_(lost))
    ).all()
    job.diff_sent = [*sent, *(r[3] for r in rows if r[3]), *(-i for i in lost)]
    title = f"search {job.id} ({job.rule_name})"
    found = [r[:3] for r in rows]
    gone_paths = [display_path(p) for p in paths]
    enqueue(session, job.webhook, job.id, title, found, gone_paths)


def deliveries(
    session: Session, sources: Sequence[str], limit: int = 20
) -> Dict[str, List[Any]]:
    """The newest POSTs of each of `sources` and how far they got:
    next_try is None for one given up."""
    rows = session.execute(
        text(
            "SELECT source, key, created, attempts, sent, next_try, error"
            " FROM (SELECT *, row_number() OVER"
            " (PARTITION BY source ORDER BY id DESC) AS n"
            " FROM webhookoutbox WHERE source = ANY(:sources)) AS w"
            " WHERE n <= :limit ORDER BY id DESC"
        ),
        {"sources": list(sources), "limit": limit},
    ).all()
    found: Dict[str, List[Any]] = {source: [] for source in sources}
    for source, *row in rows:
        found[source].append(dict(zip(DELIVERY, row, strict=True)))
    return found


DELIVERY = ("key", "created", "attempts", "sent", "next_try", "error")


def post(url: str, body: bytes, headers: Dict[str, str]) -> int:
    """POST `body` to `url` within TIMEOUT seconds in all, connected to
    an address that _addresses checked. Gives the response status."""
    scheme, host, port, path = webhook_target(url)
    address = _addresses(host, port)[0]
    sock = [socket.create_connection((address, port), timeout=TIMEOUT)]
    expired = Event()

    def cut() -> None:
        expired.set()
        try:
            sock[0].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    deadline = Timer(TIMEOUT, cut)
    deadline.start()
    try:
        if scheme == "https":
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            sock[0] = context.wrap_socket(sock[0], server_hostname=host)
        conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
        conn.sock = sock[0]
        conn.request("POST", path, body, headers)
        status = conn.getresponse().status
    except (OSError, http.client.HTTPException):
        if not expired.is_set():
            raise
    finally:
        deadline.cancel()
        sock[0].close()
    if expired.is_set():  # A reply cut short is no reply.
        raise TimeoutError("No reply in time")
    return status


def send_due(db: Any, now: Optional[int] = None) -> bool:
    """Claim the oldest due row, POST it and record how it went. False:
    none due."""
    now = int(time()) if now is None else now
    with db.session() as session:
        row = session.exec(
            select(WebhookOutbox)
            .where(col(WebhookOutbox.sent).is_(None))
            .where(col(WebhookOutbox.next_try) <= now)
            .order_by(col(WebhookOutbox.id))
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if row is None:
            return False
        row.next_try = now + LEASE
        row_id, url, key, body = row.id, row.url, row.key, row.body.encode()
        session.commit()
    status, error = 0, ""
    try:
        headers = {"Content-Type": "application/json", "Idempotency-Key": key}
        if secret := _secret():
            digest = hmac.new(secret, body, hashlib.sha256).hexdigest()
            headers["X-Mquery-Signature"] = f"sha256={digest}"
        status = post(url, body, headers)
        error = "" if 200 <= status < 300 else f"HTTP {status}"
    except ValueError as exc:  # The URL, or its address.
        error = str(exc)[:200]
    except Exception as exc:
        error = type(exc).__name__  # Never the URL.
    with db.session() as session:
        if error:  # Before any row of the URL: senders lock in one order.
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:url))"),
                {"url": url},
            )
        row = session.get(WebhookOutbox, row_id)
        if row is None:
            return True
        row.sent, row.error = (None, error) if error else (now, None)
        if error:
            row.attempts += 1
            logging.warning("Webhook %s to %s: %s", key, origin(url), error)
        if 400 <= status < 500 and status not in (408, 429):
            row.next_try = None  # Refused for good: the rows behind go on.
        elif error:
            # The rows behind it wait for the same URL too.
            wait = row.next_try = now + min(MAX_BACKOFF, 2**row.attempts)
            session.execute(
                update(WebhookOutbox)
                .where(col(WebhookOutbox.url) == url)
                .where(col(WebhookOutbox.sent).is_(None))
                .where(col(WebhookOutbox.next_try) < wait)
                .values(next_try=wait)
            )
        session.commit()
        return True


def prune(db: Any, now: Optional[int] = None) -> int:
    """Give up the rows not sent within KEEP, and drop all rows older
    than twice that. Gives how many were given up."""
    now = int(time()) if now is None else now
    with db.session() as session:
        expired = session.execute(
            update(WebhookOutbox)
            .where(col(WebhookOutbox.sent).is_(None))
            .where(col(WebhookOutbox.next_try).is_not(None))
            .where(col(WebhookOutbox.created) < now - KEEP)
            .values(next_try=None, error="Expired unsent")
        ).rowcount
        session.execute(
            delete(WebhookOutbox).where(
                col(WebhookOutbox.created) < now - 2 * KEEP
            )
        )
        session.commit()
    if expired:
        logging.warning("Gave up %s webhook POSTs unsent for a week", expired)
    return expired


COUNTS = text(
    "SELECT CASE WHEN sent IS NOT NULL THEN 'sent'"
    " WHEN next_try IS NULL THEN 'failed' ELSE 'pending' END, count(*)"
    " FROM webhookoutbox GROUP BY 1"
)


def serve(db: Any, stop: Event) -> None:
    """The sender: POSTs due rows until `stop`."""
    pruned = 0.0
    while not stop.is_set():
        try:
            if time() - pruned > 60:
                prune(db)
                pruned = time()
            if send_due(db):
                continue
        except Exception:
            logging.exception("Webhook sender failed")
        stop.wait(POLL)
