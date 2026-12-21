# Develop

How to run mquery from a checkout, test it and lint it.

## Run from source with hot reload

The development override mounts the source into the containers, reloads
the web server on change and restarts the daemon:

```sh
docker compose -f compose.yaml -f compose.dev.yaml up --build --watch
```

- UI with hot reload: <http://localhost:3000>
- API: <http://localhost:5000>, with interactive API docs at `/docs`
- Add `--profile auth` for a local Keycloak on port 8080 (`admin` / `admin`).

You still need the `secrets/postgres_password` file and `.env` from
[Install](../get-started/install.md).

## Run without Docker

There is no separate native setup guide. `deploy/docker/Dockerfile` is the
reference: it builds the patched YARA-X wheel, the rule translator
(`yx2ursa/py`), the `ursadb` binary and `ursadb` binding from ursadb at the
commit in `URSADB_REF`, and the UI, then installs them into one
environment with `uv sync --inexact`. Follow the same steps by hand if you
need to.

## Tests

Unit tests run in a container that brings its own Postgres:

```sh
docker build -t mquery_tests -f src/tests/Dockerfile .
docker run --rm mquery_tests
```

End-to-end tests run against a compose stack; see the `e2e` job in
`.github/workflows/ci.yml`.

## Lint and format

```sh
mkdir -p third_party/yara-x/dist   # uv expects it, even for lint only
uv run --locked --only-group lint ruff format src tools
uv run --locked --only-group lint ruff check src tools
uv run --locked ty check --exit-zero-on-warning --exclude src/tests --exclude src/utils src
cd src/mqueryfront && npm ci && npm run lint
```

CI runs these and a few more (see `.github/workflows/ci.yml`) on every pull request.

## Docs

The docs site is built with [Zensical](https://zensical.org) from
`docs/` and `zensical.toml`:

```sh
uvx --no-config --python 3.12 zensical==0.1.5 serve
```

[Write docs](writing-docs.md) has the build and render checks.

## Related

- [Write docs](writing-docs.md)
- [Architecture](../concepts/architecture.md)
- [Configuration](../reference/configuration.md)
