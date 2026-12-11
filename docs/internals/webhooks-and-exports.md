# Webhooks and exports

This page explains how results leave mquery: webhooks POST new matches to a receiver through an outbox in Postgres, and exports turn a hunt's matches into a file. Read it before you change `src/webhooks.py` or the export code in `src/workbench.py`.

!!! info "In short"
    - Each livehunt step or kept-hunt pass with new matches writes outbox rows in the same transaction as the matches, up to 500 matches per row.
    - The daemon POSTs each row at least once, with the same `Idempotency-Key` on every try, signed with HMAC-SHA256 when a secret is set.
    - Exports are `csv`, `jsonl`, `stix` (a STIX 2.1 bundle) or `misp` (a MISP event); a third export while two run gets 429.

## What it does and where it sits

Both are new; the old design could only download matched files and hash lists. Webhooks serve [livehunt](livehunt.md) and hunts kept live. Exports are served by the web service from the same match list as the results page; see [Read results](../guides/read-results.md).

## How it works

1. When a livehunt step or a kept-hunt pass records new matches, it writes outbox rows in the same transaction: one per 500 matches, each with a random key.
2. The daemon's sender claims a due row by moving its next try 60 seconds ahead, commits, and POSTs the body with `Idempotency-Key` set to the row's key.
3. With `webhook.secret_file` set, `X-Mquery-Signature` is `sha256=` followed by the hex HMAC-SHA256 of the exact body bytes.
4. The host must resolve to a public address, checked when the URL is set and again at each POST, and the POST connects to the address that was checked. Redirects are not followed and the response body is not read.
5. A POST that fails or takes over 10 seconds is tried again later, the wait doubling up to 120 seconds. A row not sent within 7 days is given up and shown as failed; all rows are deleted after 14 days.

```mermaid
flowchart LR
    M[Matches recorded] --> O[(Outbox row)]
    O --> C[Claim for 60 s]
    C --> A{Public address?}
    A -->|no| F[Failed]
    A -->|yes| P[POST, 10 s timeout]
    P -->|2xx| S[Sent]
    P -->|error| B[Wait up to 120 s]
    B --> C
```

*Notice that the outbox row is written with the matches, so a crash cannot record one without the other.*

A crash after the receiver took a POST but before the result was recorded sends it again after 60 seconds, with the same key. A receiver that ignores keys it has seen gets each match once.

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

## Related

- [Run live hunts](../guides/livehunt.md)
- [Read results](../guides/read-results.md)
- [HTTP API](../reference/api.md)
- [Metrics](../reference/metrics.md)
