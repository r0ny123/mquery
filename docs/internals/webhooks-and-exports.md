# Webhooks and exports

This page explains how results leave mquery: webhooks POST new matches to a receiver through an outbox in Postgres, and exports turn a hunt's matches into a file. Read it before you change `src/webhooks.py` or the export code in `src/workbench.py`.

!!! info "In short"
    - A livehunt step writes its outbox rows in the same transaction as its matches. A hunt kept live writes them when a pass ends, or when retired files drop out of its matches and no pass follows. Each row holds up to 500 matches.
    - The daemon POSTs each row at least once, with the same `Idempotency-Key` on every try, signed with HMAC-SHA256 when a secret is set.
    - Exports are `csv`, `jsonl`, `stix` (a STIX 2.1 bundle) or `misp` (a MISP event); a third export while two run gets 429.

## What it does and where it sits

Both are new; the old design could only download matched files and hash lists. Webhooks serve [livehunt](livehunt.md) and hunts kept live. Exports are served by the web service from the same match list as the results page; see [Read results](../guides/read-results.md).

## How it works

1. A livehunt step writes outbox rows in the same transaction that records its new or changed matches. A hunt kept live records its matches batch by batch, and writes its rows when the pass ends, however it ended: the matches recorded since the last pass and the files that dropped out. When a new generation retires matched files but starts no pass, the kept hunt writes a row for those files alone. Files a pass already posted are left out, so a pass that runs again from its floor does not post them twice. Each row holds up to 500 matches and has a random key.
2. The daemon's sender claims a due row by moving its next try 60 seconds ahead, commits, and POSTs the body with `Idempotency-Key` set to the row's key.
3. With `webhook.secret_file` set, `X-Mquery-Signature` is `sha256=` followed by the hex HMAC-SHA256 of the exact body bytes.
4. The host must resolve to an allowed address, checked when the URL is set and again at each POST, and the POST connects to the address that was checked. Only public addresses are allowed unless `webhook.allow_private_networks` is on. Redirects are not followed and the response body is not read.
5. A 4xx answer other than 408 and 429 is given up at once and shown as failed. Any other failure is tried again later, the wait doubling up to 120 seconds: a connect that takes over 10 seconds or fails, a POST with no full answer 10 seconds after connecting, an address that is not allowed, a redirect, a 5xx, 408 or 429. Rows behind it for the same URL wait as long. A row not sent within 7 days is given up and shown as failed; all rows are deleted after 14 days.

```mermaid
flowchart LR
    M[Matches recorded] --> O[(Outbox row)]
    O --> C[Claim for 60 s]
    C --> A{Allowed address?}
    A -->|no| B[Wait up to 120 s]
    A -->|yes| P[Connect within 10 s, then POST within 10 s]
    P -->|2xx| S[Sent]
    P -->|4xx, not 408 or 429| F[Failed]
    P -->|other failure| B
    B --> E{Older than 7 days?}
    E -->|no| C
    E -->|yes| X[Expired unsent]
```

*Notice that every failure but a plain 4xx goes round again, until the row is sent or 7 days old.*

A crash after the receiver took a POST but before the result was recorded sends it again after 60 seconds, with the same key. A receiver that ignores keys it has seen gets each match once.

## Why it is safer

The outbox makes delivery safe rather than fast. A livehunt match and its POST are committed together, and a kept hunt's POSTs are written in the transaction that ends its pass or drops its retired files. A claim is a 60-second lease rather than a lock held across the network, and every try carries the same key. The address check at send time, the pinned connection and no redirects keep a receiver name from being turned against the private network, unless private networks are allowed on purpose.

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`webhook.url`](../reference/configuration.md) | empty | Receiver for rule sets and kept hunts without their own URL. |
| [`webhook.secret_file`](../reference/configuration.md) | empty | File with the signing secret; without it POSTs are not signed. |
| [`webhook.allow_private_networks`](../reference/configuration.md) | `false` | Allow loopback, private and link-local receivers. |

Sent, pending and failed rows are counted by [`mquery_webhook_posts`](../reference/metrics.md). Setting a webhook on a kept hunt needs an admin; see [Auth and roles](auth-and-roles.md).

## Design decisions and trade-offs

- **An outbox, not an inline POST.** A receiver that is down does not lose a change, and a slow one does not hold up a scan. The cost is a row per POST and a polling sender.
- **At least once.** Exactly once would need a transaction across the network. The key moves deduplication to the receiver, which is the only side that knows what it applied.
- **Check the address at send time.** A name that later resolves to a private address is refused then, and not following redirects closes the other way in.
- **Two exports at a time.** A large export streams the whole match list; the limit keeps exports from taking all of the web service.

## Edge cases and failure modes

- Receiver down or slow: the row is tried again with a doubling wait up to 120 seconds, and the other rows for that URL wait with it.
- Receiver refuses: a 4xx other than 408 and 429 gives the row up at once; it counts as `failed` in `mquery_webhook_posts`.
- Address turns private while private networks are not allowed: the POST is not made, the error is recorded and the row is retried like any other failure, until it is sent or expires.
- Never delivered: a row not sent within 7 days is given up as "Expired unsent"; every row is deleted after 14 days.
- Daemon crash mid-POST: the 60-second claim runs out and the row is sent again with the same `Idempotency-Key`.
- Too many exports: a third export while two run gets 429.

## Related

- [Run live hunts](../guides/livehunt.md)
- [Read results](../guides/read-results.md)
- [HTTP API](../reference/api.md)
- [Metrics](../reference/metrics.md)
