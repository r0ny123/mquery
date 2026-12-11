# Benchmark on your machine

How to measure mquery on a public corpus slice and rule set with one command, and read the result. Every number it prints is from the machine it ran on and says nothing about another.

```sh
tools/bench/run.sh
```

Run it from the repository root, on Linux, with Docker, `git`, `openssl` and Python 3. It:

1. downloads 1,000 disarmed SOREL-20M samples from the public bucket and checks each against the sha256 list in `tools/bench/sorel_2000.tsv` (no key needed; the samples are never run),
2. fetches [signator-rules](https://github.com/malpedia/signator-rules) at a pinned commit,
3. builds the image `mquery:bench-<commit>` if it is missing, starts its own compose stack (project `mquerybench`, bound to 127.0.0.1:8123, canary audits on, settings from `bench.env` in the results folder and not from your `.env`) and indexes the samples,
4. runs the hunts, writes the results to `bench-results/<time>/` and stops the stack.

`--count N` takes the first N of the 2,000 listed samples and `--out DIR` sets the results folder. The data stays in that folder: about 1.7 GB of samples and 3 GB of index and database for the default slice. Delete it when you are done. Expect about 9 minutes for the default 1,000-sample slice on a 4-core cloud machine (8 min 39 s measured, after the corpus download and image build); the rule check (1,687 sequential compiles) is most of it. The 50-sample CI run takes about 15 minutes on a GitHub runner.

## What it measures

- Candidates per rule: for every signator rule that YARA-X accepts, the share of the corpus bytes its index query keeps, from the server's own exact count (`/api/yara/check`), as a distribution over rules. `bytes_kept_vs_brute_force` is the index's predicted bytes over all rules against scanning every file for every rule; it is a prediction, not bytes the hunts scanned. Most signator rules match nothing on this slice, so the median and 90th percentile are 0; the share of rules with any candidate is the informative number.
- Hunt time: a full hunt of 1, 30 and as many rules as fit in the 1 MiB the server accepts, five rounds with the three sizes interleaved, as the median and the range of the rounds (with five rounds that range is the interval). The three sets are independent random draws. Results are never reused and the canary audits run during the hunts. Hunts of rules with no candidates are dominated by compile and queue time.
- Rerun: the first rules with candidates, hunted, then hunted again, then hunted with an edited description, in five disjoint sets. It reports files scanned and wall time of each step.
- Canary: the audits the daemon ran on these hunts. `canary_misses` counts audits that found a match the index had left out and must be 0. An audit draws up to 32 files the index left out near the rule's query; `canary_bound_max` is the largest 95% upper bound on the share of audited files that match. It is 0 when an audit drew fewer than 32 (it checked them all) and `1 - 0.05^(1/32)` = 8.9% when it drew 32, so that figure reflects the draw size, not a measured rate. Audits that did not finish have no bound and are counted in `canary_audits_unbounded`.

## Read the output

- `summary.md` has the machine (CPU, cores, RAM, disk, load), the inputs and the headline table.
- `summary.json` has the same numbers with the per-round data and every canary audit.
- `candidates_cdf.svg` and `hunt_latency.svg` are the charts.

To check that two runs of the same inputs agree, compare them. A headline agrees when the two values are within 10% or their ranges overlap; runs with different counts, rule sets, rounds or seeds are refused:

```sh
python3 tools/bench/bench.py compare run-a/summary.json run-b/summary.json
```

## Use a stack you already run

`--no-docker` skips the compose stack. Give the URL of the web service, the folder the samples are downloaded to (`--samples`), a sample store folder the daemon can read (`--store`; a rerun can only reuse stored samples), the samples path as the indexer sees it (`--sample-prefix`) and a command that runs `mquery-indexer`:

```sh
tools/bench/run.sh --no-docker --url http://127.0.0.1:5000 \
  --samples /srv/bench/samples --sample-prefix /srv/bench/samples \
  --store /srv/bench/store --indexer mquery-indexer
```

Start the daemon with `CANARY_ENABLED=true`, leave `lanes.enabled` off (the run stops if a rule is priced for the sweep lane), keep the `default` group free of other samples, and run nothing else on the machine while it measures.
