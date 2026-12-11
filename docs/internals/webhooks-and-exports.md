# Webhooks and exports

This page explains how results leave mquery. Webhooks POST changes to an
external receiver through a durable outbox. Exports turn a filtered match list
into a file a person or another tool can read.

> In short
> - The outbox signs each POST with HMAC-SHA256 and sends at most 500 matches at a time.
> - Delivery is at least once, so the `Idempotency-Key` lets a receiver deduplicate.
> - Exports are csv, jsonl, stix or misp; at most two run at once and the third gets 429.

## What it does and where it sits

A webhook carries the new and gone matches of a livehunt pass or a kept hunt to
a configured URL. An export is a one-off download of the matches of a hunt. In
the [architecture picture](../concepts/architecture.md) both are in the web
service: the webhook outbox reads from Postgres, and the export reads the same
match list that the results page shows.

## Before and now

| Component | Before | Now |
| --- | --- | --- |
| Delivery | Send inline and lose it on a failure | Durable outbox with leases and retries |
| Signing | None | HMAC-SHA256 in `X-Mquery-Signature` when a secret file is set |
| Duplicate control | None | Same `Idempotency-Key` on every retry |
| Batch size | Whole change in one POST | At most 500 matches per POST |
| Formats | One download shape | csv, jsonl, STIX 2.1 bundle and MISP event |

Legend: solid boxes are work the web service does, the hatched box is the
outbox in Postgres, and the dashed gate is the address check before a POST.

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| Outbox instead of inline POST | A receiver outage cannot lose a change | `mquery_webhook_posts` shows sent, pending and failed |
| Signature and idempotency key | A receiver can verify and deduplicate | Same key on every retry of one POST |
| Bounded POST | Large passes do not stall one request | 500 matches per POST |
| Four export formats | Feeds other tools without a conversion step | Two exports may run at once |

## How it works

1. A pass with new or gone matches creates one outbox row. The row carries the
   destination, the payload and an idempotency key that stays the same across
   retries.
2. A sender leases a pending row for 60 s and POSTs it. The body holds at most
   500 matches; a larger pass is split into several POSTs.
3. If `webhook.secret_file` is set, the body is signed with HMAC-SHA256 and the
   signature goes in `X-Mquery-Signature`. The receiver checks it with the same
   secret.
4. The URL is checked before delivery. Loopback, private, link-local and cloud
   metadata addresses are refused unless `webhook.allow_private_networks` is
   true, and redirects are not followed.
5. A failed POST goes back to pending with a delay that doubles up to 120 s.
   Rows are kept for 7 days. An export runs separately and produces a csv,
   jsonl, STIX 2.1 bundle or MISP event.

```mermaid
flowchart LR
    A[Pass with changes] --> B[Outbox row with idempotency key]
    B --> C[Lease for 60 seconds]
    C --> D{Public address?}
    D -->|no| E[Failed, no POST]
    D -->|yes| F[Sign with HMAC-SHA256]
    F --> G[POST up to 500 matches]
    G --> H{10 second timeout?}
    H -->|ok| I[Sent]
    H -->|fail| J[Backoff up to 120 seconds]
    J --> B
    K[Export request] --> L{Two running?}
    L -->|yes| M[429]
    L -->|no| N[csv, jsonl, stix or misp]
```

## Why it is safer

At-least-once delivery means a POST can happen twice if a lease runs out before
the receiver answers. The `Idempotency-Key` stays the same for all attempts of
one row, so a receiver that remembers keys can apply the change once. The
signature lets it check that the body came from this server and was not changed
in transit.

The address check runs on every attempt, not only when the URL is saved. A DNS
name that later resolves to a private address is refused at send time. Not
following redirects closes the other route to an internal address.

Exports are limited to two at a time so a large match list cannot consume all
the workers. A third request gets 429 and can retry. The formats are fixed:
`stix` produces a STIX 2.1 bundle and `misp` produces a MISP event, so a receiver
does not need to know the match table layout.

## Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `webhook.url` | empty | Set the receiver for rule sets and kept hunts with no webhook of their own. |
| `webhook.secret_file` | empty | Point at the signing secret to enable HMAC-SHA256 signatures. |
| `webhook.allow_private_networks` | `false` | Only when the receiver really is on a private network you trust. |
| `mquery.metrics_public` | `false` | Allow an unauthenticated Prometheus scrape of `webhook_posts` and the other gauges. |

The delivery limits are fixed: 500 matches per POST, 10 s timeout, 60 s lease,
120 s backoff cap and 7 days retention. The URL on a kept hunt is admin only.
The keys are in [Configuration](../reference/configuration.md), the endpoints
in [HTTP API](../reference/api.md) and the gauge in
[Metrics](../reference/metrics.md).

## Design decisions and trade-offs

A durable outbox costs a database row per change and a polling sender, but it
means a receiver being down does not lose a pass. Sending inline would be
simpler and would drop changes on the first failure.

At-least-once was chosen over exactly once because it needs no transaction
across the network. The idempotency key moves the deduplication to the receiver,
where it belongs.

Splitting a large pass into POSTs of 500 matches avoids one huge request, at
the cost of more attempts and more chances for a partial delivery. Checking
the broadcast state through `mquery_webhook_posts` makes that visible.

## Edge cases and failure modes

- A stalled reader that never answers holds its lease for 60 s. The row is then
  leased again and the same idempotency key is used.
- A destination on a private network is refused without the explicit setting,
  and a redirect is never followed even when the first address was public.
- A failed POST goes back to pending with doubling backoff up to 120 s. After
  7 days the row is no longer retried and is shown as failed.
- A receiver that reports success but applied nothing will not get another
  attempt, so it must check the idempotency key.
- A third simultaneous export gets 429; the two running exports finish
  normally.

## Related

- [Live hunt guide](../guides/livehunt.md)
- [HTTP API](../reference/api.md)
- [Metrics](../reference/metrics.md)
- [Configuration](../reference/configuration.md)
