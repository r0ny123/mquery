# Web, UI, and HTTP API

This page is about the front door of mquery. It explains the FastAPI process that accepts rules, the React interface it serves, and the HTTP endpoints that a script or the SDK calls.

!!! note "In short"
    - The web process serves the built React bundle and one JSON API used by both the interface and scripts.
    - Each request passes through role checks and typed validation before it reaches the queue or the database.
    - `/api/health` is unauthenticated and reuses a cached scrub report; `/metrics` is public only when `mquery.metrics_public` is true.

## 1. What it does and where it sits

The web service is the only way in. A browser loads the React interface from the same process that answers `/api/...` calls; the CLI and SDK use those same endpoints. The process reads its settings at startup, holds the role rules, and writes submissions into the Postgres queue. It never scans files itself. For the wider picture, see the architecture diagram linked from [Architecture](../concepts/architecture.md).

Interactive documentation for the stable endpoints is served at `/docs`. This page describes the request path and the groups of endpoints; the full list with parameters is in [API reference](../reference/api.md).

## 2. Before and now

The service now has a single validated entry path for every client. The table lists what that path guarantees.

| What changed | Why it matters | Evidence |
| --- | --- | --- |
| One HTTP surface serves the interface and scripts | Both go through the same role checks and the same validation | The endpoint groups listed below |
| Request bodies are typed models | Bad input is refused before it takes a queue slot or a compile slot | Validation runs inside the web process |
| Health checks reuse a cached scrub report | A polling healthcheck costs one cached lookup, not a stat for every segment | The report is refreshed at most once every 30 seconds |
| Metric access is decided by a setting | `/metrics` can stay private when authentication is on | Controlled by `mquery.metrics_public` |

## 3. How it works

1. A browser or script sends a request to the web server on port 5000.
2. The role checker reads the bearer token when there is one. Without a token the caller gets the configured default role.
3. Pydantic models validate the request body and its fields. A malformed body stops here.
4. The route decides where the work goes. A submission writes a job and its steps to Postgres; a read queries the database; a health check reads the cached scrub report.
5. Workers acknowledge outcomes back into the database, and later polls return them as JSON.

```mermaid
flowchart LR
    B[Browser or script] --> W[Web server]
    W --> R{Token?}
    R -->|none| A[Default role]
    R -->|present| J[Decode token]
    A --> V[Validate request]
    J --> V
    V -->|invalid| E[400 or 422]
    V -->|valid| H{Route}
    H -->|write| Q[(Postgres queue)]
    H -->|read| D[(Database)]
    H -->|health| C[Cached scrub report]
    Q --> D
    D --> O[JSON answer]
    C --> O
```

*What to notice: roles and validation sit in front of every route, so the UI and a script cannot bypass them.*

The endpoints the interface and clients use fall into these groups:

| Area | Endpoints |
| --- | --- |
| Hunts | `POST /api/query`, `GET /api/job/{id}`, `GET /api/job/{id}/translation`, `GET /api/job/{id}/explain` |
| Rule tools | `POST /api/quick`, `POST /api/yara/check`, `POST /api/yara/quality` |
| Results | `GET /api/matches/{id}`, `GET /api/facets/{id}`, `GET /api/export/{id}` with `csv`, `jsonl`, `stix` or `misp` output, at most two exports at once |
| Livehunt | `POST` and `GET` for livehunt rules and matches |
| Library | `POST /api/library/import` |
| Operations | `GET /api/health`, `GET /api/corpus`, `GET /api/backend`, `GET /metrics` |

## 4. Why it is safe

Roles are `nobody`, `user` and `admin`, plus action roles such as `can_view_queries` and `can_manage_queries`. When authentication is off everyone is an admin; when it is on an unsigned caller is `nobody`. Tokens are signed with RS256 and use the `account` audience, and roles from the token are combined with the configured default roles. An endpoint declares the role it needs, so a caller with the wrong role gets a 403 before any work starts.

Validation happens in the web process, not in the worker. A body that does not match its model gets a 422; a rule that admission refuses gets a 400; a busy compile pool gets a 503 with a hint to retry. Keeping these checks here means a rejected request never takes a lease or a compile slot.

`/api/health` is deliberately unauthenticated so a container healthcheck and a load balancer can call it without a login. It returns 200 while the database answers and no current segment failed its scrub, and 503 when the database is unreachable or a segment failed. It warns about segments overdue for a scrub. The scrub report is cached for 30 seconds, so a tight polling loop costs one cached lookup rather than a stat for every segment.

The numbers in this section are constants of the current build, not benchmarks. Measured figures are collected in [Performance](../concepts/performance.md).

## 5. Configuration

| Key | Default | When to change |
| --- | --- | --- |
| `mquery.metrics_public` | `false` | Set to `true` only when Prometheus cannot present an admin token. Block `/metrics` at the reverse proxy for everyone else. |
| `mquery.scrub_days` | `30` | Changes how old a segment must be before `/api/health` warns about it. |

Both are described in [Configuration](../reference/configuration.md). Who can read `/metrics` is summarised in [Metrics](../reference/metrics.md).

## 6. Design decisions and trade-offs

Serving the React bundle from the web process keeps deployment to one port and one origin, so there is no separate front-end host to configure. The trade-off is that a web restart briefly interrupts the interface as well as the API.

Roles are additive rather than exclusive: a role implies the action roles it needs. That makes the endpoint rules short, but it means you should grant `user` or `admin` rather than hand-picking action roles unless you have a reason.

Health checks stay open because a healthcheck has no identity to check. The cached report trades freshness for cost, which is fine because a scrub failure shows up within the cache window. Metrics take the opposite stance: they are useful to an operator but reveal queue depths and worker counts, so they default to admin only.

## 7. Edge cases and failure modes

- An invalid or expired token gives the caller the default role. With authentication on that is `nobody`, so the request ends in 403 and names neither the token nor the user.
- A malformed body is rejected by validation with 422. A rule that compiles to an unsupported full scan gets 400 unless the server allows slow queries and the request forces them.
- A full disk or an unreachable database makes `/api/health` answer 503 with a short text body. The scrub warning cannot be computed either, so the cached report is used until it expires.
- A cancelled job stays in the database for a while. Reads still return its last counters and status, but no worker takes another step.
- With authentication on and `mquery.metrics_public` left at `false`, a scraper without an admin token gets 403 on `/metrics`.

## 8. Related

- [API reference](../reference/api.md)
- [Configuration](../reference/configuration.md)
- [Metrics](../reference/metrics.md)
- [Job pipeline and queue](job-pipeline-and-queue.md)
