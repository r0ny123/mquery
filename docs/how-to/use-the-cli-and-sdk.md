# Use the CLI and Python client

The `mquery` command line and the `mquery_client` package talk to the same
HTTP API as the web UI. This page lists their commands and exit codes.

## Install and connect

Install the client from a checkout of the repository:

```sh
python -m pip install ./sdk
```

Set `MQUERY_URL` to the server address, `http://localhost` by default, and
`MQUERY_TOKEN` to your Bearer token if the server requires one. The token
is read from the environment; do not put it in a command line.

```sh
export MQUERY_URL=http://localhost
mquery hunt rule.yar --wait --json
```

## Commands

| Command | What it does |
| --- | --- |
| `mquery hunt RULE [--wait] [--timeout S] [--json] [--force-slow-queries] [--full-run]` | Submit a rule file. `--wait` polls to a final status. |
| `mquery quick hex\|text\|hash VALUE [--ascii] [--wide] [--nocase] [--wait] [--timeout S] [--json]` | Make a rule from a value, print it to stderr and hunt with it. |
| `mquery matches JOB` | Print available matches as JSON lines. |
| `mquery why JOB FILE` | Explain a match or non-match; FILE is a catalog id, SHA-256 or path. |
| `mquery export JOB [--format csv\|jsonl\|stix\|misp] [--keep FACET=VALUE]` | Stream the filtered matches to stdout. Repeat `--keep` for more facets. |
| `mquery check RULE [--family GROUPS] [--json] [--fail-on-hits]` | Run the rule quality check; see [Check a rule](check-a-rule.md). |
| `mquery live add RULE [--name NAME] [--webhook URL]` | Add a livehunt rule set; the name defaults to the file stem. |
| `mquery live ls` | List livehunt rule sets as JSON. |
| `mquery live keep JOB [--off] [--webhook URL]` | Keep a done hunt live, or stop. |
| `mquery live diff JOB` | Print the last pass of a kept hunt as JSON. |
| `mquery library ls\|log ID\|sync ID\|rm-source ID` | List, show history, sync or remove library sources. |
| `mquery library import PATH [--tag TAG]` | Import a rule file or directory; `--tag` repeats. |
| `mquery library source NAME URL [--branch B] [--glob G] [--interval S]` | Add a git source; admin only. |

`--timeout` requires `--wait`. `--force-slow-queries` needs the server's
`query_allow_slow` setting. Downloads are by match id only, so a sample is
never fetched by an arbitrary path. See the [API reference](../reference/api.md)
for the endpoints behind each command.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The command completed. A hunt submitted without `--wait` is `submitted`, not finished. |
| `2` | A hunt ended incomplete, cancelled or failed, or `matches` read a still running hunt. |
| `1` | A client error, an HTTP error, or goodware hits with `check --fail-on-hits`. |
| `130` | Interrupted with Ctrl-C. |

`matches` can print partial results while a hunt is still running; its exit
code tells you whether the list is complete.

## Python client

`Client` is synchronous. `AsyncClient` has the same core methods under the
same names, as coroutines. Use `Client` as a context manager, and
`AsyncClient` with `async with`:

```python
from mquery_client import Client

with Client("http://localhost", token=None) as client:
    job = client.submit(open("rule.yar").read())
    result = client.wait(job, timeout=60)
    for match in client.matches(job):
        print(match["file"])
    print(client.facets(job).keys())
```

Both clients have `submit`, `check`, `job`, `wait`, `match_page`, `matches`,
`explain`, `cancel`, `keep_live`, `diff`, `download`, `live_add`,
`live_list`, `live_remove`, `quick` and `health`. `Client` also has
`facets`, `tag`, `export`, `library` and the `library_*` methods. `wait` polls until a
final status or a timeout, and raises `WaitTimeout` with the last status.

`mquery_client` ships with the repository as the package `mquery-client`.
Its full method names and arguments are in the installed package.
