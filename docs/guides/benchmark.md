# Run the benchmark

This page shows how to measure mquery on your own machine, with one command, on a public corpus slice and rule set. Every number it prints is from the machine it ran on and says nothing about another.

```sh
tools/bench/run.sh
```

Run it from the repository root, on Linux, with Docker, `git`, `openssl` and Python 3. It downloads 1,000 disarmed SOREL-20M samples and checks each against a sha256 list, fetches [signator-rules](https://github.com/malpedia/signator-rules) at a pinned commit, starts its own compose stack and indexes the samples, then runs the hunts and writes the results to `bench-results/<time>/`. The samples are never run and no key is needed. The stack uses `bench.env` from the results folder, not your `.env`, and stops when the run ends. The data stays in that folder: about 1.7 GB of samples and 3 GB of index and database for the default slice. Delete it when you are done.

`--count N` takes the first N of the 2,000 listed samples and `--out DIR` sets the results folder. The rules are checked out into a `rules` folder inside it. A `rules` folder already checked out at the pinned commit is used as it is, whoever made it. Otherwise, if that folder is there and the benchmark did not make it, the run stops with exit code 2 and leaves it alone: move it or pick another `--out`. A checkout the benchmark made at another commit is replaced by a fresh one, fetched beside it and then swapped in.

## What it measures

It measures candidates per rule from the server's exact count, hunt time for 1, 30 and as many rules as fit in the 1 MiB the server accepts over five interleaved rounds, a rerun that shows files scanned and wall time with and without result reuse, and the canary audits run during those hunts. `canary_misses` counts audits that found a match the index had left out and must be 0. `canary_bound_max` reflects the draw size, not a measured rate.

## Read the output

`summary.md` has the machine, the inputs and the headline table, `summary.json` has the same numbers with per-round data and every audit, and `candidates_cdf.svg` and `hunt_latency.svg` are the charts. To check that two runs of the same inputs agree:

```sh
python3 tools/bench/bench.py compare run-a/summary.json run-b/summary.json
```

A headline agrees when the two values are within 10% or their ranges overlap; runs with different counts, rule sets, rounds or seeds are refused.

## Use a stack you already run

`--no-docker` skips the compose stack. Give the URL of the web service, the folder the samples are downloaded to, a sample store folder the daemon can read, the samples path as the indexer sees it and a command that runs `mquery-indexer`:

```sh
tools/bench/run.sh --no-docker --url http://127.0.0.1:5000 \
  --samples /srv/bench/samples --sample-prefix /srv/bench/samples \
  --store /srv/bench/store --indexer mquery-indexer
```

Start the daemon with `CANARY_ENABLED=true`, leave `lanes.enabled` off (the run stops if a rule is priced for the sweep lane), keep the `default` group free of other samples, and run nothing else on the machine while it measures.

## Related

- [Performance](../concepts/performance.md)
- [Certificates and canaries](../internals/certificates-and-canaries.md)
- [Deploy for production](deploy.md)
