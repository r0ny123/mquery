# Use the CLI and Python client

The `mquery` command line and the `mquery_client` package talk to the same HTTP API as the web UI. This page lists their commands, global options and exit codes.

## Install and connect

Install the client from a checkout of the repository:

```sh
python -m pip install ./sdk
```

`--url` is a global option, so put it before the command:

```sh
mquery --url http://localhost hunt rule.yar --wait --json
```

It falls back to `MQUERY_URL`, then to `http://localhost`. Set `MQUERY_TOKEN` to your Bearer token if the server requires one. The token is read from the environment; do not put it in a command line.

## Daemon and indexer commands

The web server runs with `uvicorn mquery.app:app`. Two programs do the work around it:

```sh
mquery-daemon --scale 4 default
mquery-indexer add default /mnt/samples/a.exe
mquery-indexer run default --once
```

`mquery-daemon` starts the scan workers for an agent group. `mquery-indexer` manages the catalog and builds index generations; its commands are `add`, `retire`, `place`, `run`, `rollback`, `gc`, `scrub`, `migrate-store`, `compact-store` and `verify-store`. In a compose deployment, run them inside the container with `docker compose exec indexer ...`. Every argument and default is in the [CLI reference](../reference/cli.md).

## Client commands

| Command | What it does |
| --- | --- |
| `mquery hunt RULE [--wait] [--timeout S] [--json] [--force-slow-queries] [--full-run]` | Submit a rule file. `--wait` polls to a final status. |
| `mquery quick hex\|text\|hash VALUE [--ascii] [--wide] [--nocase] [--wait] [--timeout S] [--json] [--force-slow-queries] [--full-run]` | Make a rule from a value, print it to stderr and hunt with it. |
| `mquery check RULE [--family GROUPS] [--json] [--fail-on-hits]` | Run the rule quality check; see [Check a rule](check-a-rule.md). |
| `mquery matches JOB [--wait] [--save DIR]` | Print available matches as JSON lines. `--wait` lists them once the hunt is over, and `--save` also downloads each sample, named by its SHA-256. |
| `mquery why JOB FILE` | Explain a match or non-match; FILE is a catalog id, SHA-256 or path. |
| `mquery export JOB [--format csv\|jsonl\|stix\|misp] [--keep FACET=VALUE]` | Stream the filtered matches to stdout. Repeat `--keep` for more facets. |
| `mquery live add RULE [--name NAME] [--webhook URL]` | Add a livehunt rule set; the name defaults to the file stem. |
| `mquery live ls` | List livehunt rule sets as JSON. |
| `mquery live keep JOB [--off] [--webhook URL]` | Keep a done hunt live, or stop. |
| `mquery live diff JOB` | Print the last pass of a kept hunt as JSON. |
| `mquery library ls\|log ID\|sync ID\|rm-source ID` | List, show history, sync or remove library sources. |
| `mquery library import PATH [--tag TAG]` | Import a rule file or directory; `--tag` repeats. |
| `mquery library source NAME URL [--branch B] [--glob G] [--interval S]` | Add a git source; admin only. |

`--force-slow-queries` and `--full-run` work on both `hunt` and `quick`. The first needs the server's `query_allow_slow` setting, and the second scans every candidate again instead of reusing verdicts from an earlier hunt. `--timeout` requires `--wait`. Downloads are by match id only, so a sample is never fetched by an arbitrary path. See the [API reference](../reference/api.md) for the endpoints behind each command.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The command completed. A hunt submitted without `--wait` is `submitted`, not finished. |
| `2` | A hunt ended incomplete, cancelled or failed, `matches` read a still running hunt, or `check` gave an incomplete answer, unless goodware hits with `--fail-on-hits` take precedence. |
| `1` | A client error, an HTTP error, or goodware hits with `check --fail-on-hits`. For `check` this wins over `2`. |
| `130` | Interrupted with Ctrl-C. |

`matches` can print partial results while a hunt is still running; its exit code tells you whether the list is complete.

## Python client

`Client` is synchronous. `AsyncClient` has the same core methods under the same names, as coroutines. Use `Client` as a context manager, and `AsyncClient` with `async with`:

```python
from mquery_client import Client

with Client("http://localhost", token=None) as client:
    job = client.submit(open("rule.yar").read())
    result = client.wait(job, timeout=60)
    for match in client.matches(job):
        print(match["file"])
    print(client.facets(job).keys())
```

Both clients have `submit`, `check`, `job`, `wait`, `match_page`, `matches`, `explain`, `cancel`, `keep_live`, `diff`, `download`, `live_add`, `live_list`, `live_remove`, `quick` and `health`. `Client` also has `facets`, `tag`, `export`, `library` and the `library_*` methods. `wait` polls until a final status or a timeout, and raises `WaitTimeout` with the last status.

`matches` reads pages of 100 matches first and 1,000 after that; give `page_size` for a fixed size.

`mquery_client` ships with the repository as the package `mquery-client`. Its full method names and arguments are in the installed package.

## Related

- [CLI reference](../reference/cli.md)
- [Web and API](../internals/web-and-api.md)
