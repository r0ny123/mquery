# Web, UI, and HTTP API

This page explains the web service: the FastAPI process that serves the React interface and the JSON API that the interface, the CLI and the SDK all use. Read it before you add or change an endpoint in `src/app.py`.

!!! info "In short"
    - One process serves the interface and the API, so the UI and scripts go through the same role checks.
    - A submitted rule is compiled and translated in a child process before any job exists; a bad rule never reaches the queue.
    - `/api/health` needs no login and caches its scrub report for 30 seconds. `/metrics` needs an admin unless `mquery.metrics_public` is set.

## What it does and where it sits

The web service is the only way in. It reads and writes Postgres, and it does not scan files for hunts; only `GET /api/job/{id}/explain` scans the one file it explains, in a child process. A submission becomes a job and its steps in the queue (see [Job pipeline and queue](job-pipeline-and-queue.md)); reads return what workers have recorded. Interactive documentation is served at `/docs`; the `stable` tag marks the supported endpoints. The full list is in the [API reference](../reference/api.md).

## Before and now

The old service was also FastAPI with a React interface. It had endpoints to submit a query, follow a job, list and download matches, and manage the old ursadb task queue. The endpoint groups below marked new did not exist.

| Area | Endpoints | New |
| --- | --- | --- |
| Hunts | `POST /api/query`, `GET /api/job/{id}`, `DELETE /api/job/{id}`, `GET /api/job` | |
| Hunt details | `GET /api/job/{id}/translation`, `GET /api/job/{id}/explain`, `POST /api/job/{id}/live`, `GET /api/job/{id}/diff` | yes |
| Rule tools | `POST /api/yara/check`, `POST /api/quick`, `POST /api/yara/quality`, `GET /api/yara/modules` | yes |
| Results | `GET /api/matches/{id}`, `GET /api/download/...` | |
| Result tools | `GET /api/facets/{id}`, `POST /api/tags/{id}`, `GET /api/export/{id}` (`csv`, `jsonl`, `stix`, `misp`) | yes |
| Livehunt | `/api/livehunt/rules`, `/api/livehunt/matches` | yes |
| Rule library | `/api/library`, `/api/library/import`, `/api/library/sources` | yes |
| Operations | `GET /api/health`, `GET /api/corpus`, `GET /metrics` | yes |

## How it works

1. A browser or script calls the web service on port 5000.
2. With authentication on, a bearer token is checked: RS256 signature, audience `account`, not expired. A malformed or invalid token gets 401. A request without a token has no roles.
3. The route's role check runs. A caller without a needed role gets 401 if anonymous and 403 otherwise.
4. FastAPI validates the body against its model; a body that does not fit gets 422.
5. For `POST /api/query`, YARA-X compiles the rule in a child process with time and memory limits, and the translator builds its index query (see [Rule translator](rule-translator.md)). Then the job and its steps are written to Postgres.

```mermaid
flowchart LR
    C[Browser or script] --> T{Token valid?}
    T -->|invalid| U[401]
    T -->|valid or none| R{Role allowed?}
    R -->|no| F[401 or 403]
    R -->|yes| V{Body valid?}
    V -->|no| E[422]
    V -->|yes| A[Admission]
    A -->|refused| B[400, 422 or 503]
    A -->|accepted| Q[(Postgres)]
```

*Notice that every refusal happens before anything is written to the queue.*

Every response carries `X-Content-Type-Options`, `X-Frame-Options: DENY` and a same-origin referrer policy. The interface's HTML pages also get a content security policy that allows only the service itself and the OpenID server.

## Health and metrics

`/api/health` answers without a login so a container healthcheck or load balancer can call it. It answers 200 `ok` while the database responds, adding a warning line when segments are overdue for a scrub. It answers 503 when the database is unreachable or a segment of a current generation failed its scrub. The scrub report is cached for 30 seconds, so a tight polling loop costs a lookup, not a stat of every segment.

`/metrics` needs the `admin` role unless [`mquery.metrics_public`](../reference/configuration.md) is true. The values are cached for 5 seconds; see [Metrics](../reference/metrics.md).

## Why it is safer

Before, a rule was parsed in the web process itself. Now every refusal happens before a job exists, and the compile runs in a child process with time and memory limits, so a rule that compiles forever or eats memory is killed with its child while the web service keeps serving. The scrub report behind `/api/health` is cached for 30 seconds, so a tight healthcheck costs a lookup. [Performance](../concepts/performance.md) shows where hunt time goes.

## Configuration

| Key | Default | Meaning |
| --- | --- | --- |
| [`mquery.metrics_public`](../reference/configuration.md) | `false` | Serve `/metrics` without authentication. |
| [`mquery.scrub_days`](../reference/configuration.md) | `30` | How often each segment is verified in full; older ones show as overdue in `/api/health`. |
| [`yarax.compile_timeout`](../reference/configuration.md) | `30` | Seconds a rule may take to compile before it is refused. |

Who can call what is in [Auth and roles](auth-and-roles.md).

## Design decisions and trade-offs

- **One process for the interface and the API.** One port and one origin, no separate front-end host. A web restart interrupts both.
- **Compile in a child process.** A rule that compiles forever or eats memory is killed with its child; the web service keeps serving.
- **An open health endpoint.** A healthcheck has no identity to check. It returns counts only; which segments failed is for `mquery-indexer scrub --status`.

## Edge cases and failure modes

- Bad or expired token: 401. A caller without a needed role gets 401 if anonymous and 403 otherwise.
- Body that does not fit the model: 422.
- Rule YARA-X rejects: 400. A compile past `yarax.compile_timeout`: 422.
- Every compile slot busy for 2 seconds: 503 with `Retry-After: 30`.
- A third export while two run: 429.
- Database unreachable, or a segment of a current generation failed its scrub: `/api/health` answers 503.

## Related

- [API reference](../reference/api.md)
- [Auth and roles](auth-and-roles.md)
- [Admission and lanes](admission-and-lanes.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
