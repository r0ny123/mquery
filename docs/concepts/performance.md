# Performance

This page records the measurements behind mquery's design choices. Each claim gives the number, what was measured, the data and machine, and the method, so you can judge how far the result carries.

## How we measure

- Cloud container: 4 shared vCPU Xeon at 2.10 to 2.30 GHz, 15 to 15.7 GiB RAM, virtio and SSD storage. Every number taken there is labelled "measured in a cloud container (estimate)".
- Quiet box: load below about 1.5. Other hosts are named as such.
- Before: the old design with Redis and rq, libyara, yaramod and the C++ ursadb daemon over ZMQ.
- Where several runs were taken, the median is the headline figure. A load gate discards wall times measured under load above 2.
- When two measurements of the same thing disagree, the later one wins.

## Hunt and queue time

- Before, one agent, 56,355 files / 3.83 GiB, quiet box: 79.24 s median of 3, 711 files/s and 49.5 MiB/s. Agent CPU was 1,125 to 1,190 us/file and the whole stack 1,384 to 1,583 us/file. About 41% of agent CPU was in libyara rule matching; the rest was per-batch overhead of a fork, a new database connection, 5 SQL round trips, compilation and a pop. Method: instrumented run with a load gate that discarded wall times under load above 2.
- Before, scale-out on the quiet box: 1, 2 and 4 agents gave 1.0x, 2.08x and 3.40x on the broad hunt. The old design scaled until it ran out of CPUs, but each batch carried about 58 ms of fixed overhead. Method: the same broad hunt at each worker count.
- Before, head-of-line blocking, quiet box, four agents: a selective hunt alone took 0.70 s p50; behind one broad hunt 14.27 s p50 (20x), and behind two 35.59 s p50 (51x). Method: p50 wall time with broad hunts queued ahead.
- Dispatch harness, 50-file batches, four workers, load 1.4 to 25: Redis and rq delivered 24 batches/s before; the leased Postgres table delivered 448 batches/s with synchronous commit and 2,249 with synchronous commit off. rq was about 30x slower and capped a worker near 1,200 files/s before any scanning. Method: dispatch throughput harness, run on the harness host, not a cloud estimate.
- End-to-end hunt, 20,000 files with 207 matches and `--scale 4`: 12.49 s median before with rq and Redis, 1.98 s now with the Postgres queue, and 1.98 s in the later final build. On a different host, later: 20.81 s before and 4.21 s now (4.9x) over 20,000 files, measured in a cloud container (estimate). Method: end-to-end hunt wall time. These are two hosts, not one comparison series.
- Queue chaos, measured in a cloud container (estimate): one hour, 32 workers, 764,705 batches (38 million files) at 212.4 batches/s. With 1,763 kill -9 signals and 59 cancels there were 0 lost and 0 double deliveries. Method: chaos stress on a queue that uses row locking with skip locked, leases, heartbeats and a reaper.
- Streaming candidates, one million files, measured in a cloud container (estimate): peak RSS 522.4 MB before and 2.9 MB now; time to first batch 12.971 s before and 0.163 s now; path JSON 102,000,000 bytes before and 652,800 now; write-ahead log 136,568,128 bytes before and 751,664 now. Method: before sent full path lists into Postgres, after streams ranges.
- Cancel of a small job behind a large one: 31 s before with rq FIFO and 0.13 s now with Postgres. rq lost 15 of 20 batches on a host kill and 2,924 of 3,000 on a Redis restart; the leased queue lost 0 under kill -9. Method: cancel and fault-injection test on the bench host.
- Livehunt chaos, measured in a cloud container (estimate): 300 files, three workers, 20 kill -9 signals, one Postgres restart and one rule edit produced 300 cursor positions and 300 outcomes, with 0 missing and 0 duplicates. Method: chaos test on livehunt cursors.
- Rule edits: before, a full ruleset blocked a worker for 5.5 s at 11k rules and 7.9 s at 14k rules; a 1, 10 or 50-rule edit blocked 0.022, 0.022 and 0.085 s. In the built version an edit blocks 0.13 s instead of 8.8 s at 14k rules. A later synthetic 1k-rule run gave 0.36 s median, measured in a cloud container (estimate). Method: worker block time during rule edits.
- Keep-live: 0 diffs against a fresh hunt over 5 rounds and a 200-file pass, with a median of 107x fewer bytes and 4.8x faster, measured in a cloud container (estimate). Method: compare reused results with a fresh hunt.
- Canary auditor, 4,051 Malpedia files: relaxed sampling found 13 of 13 planted faults; uniform sampling found 0 of 13. Limits are 10 CPU s per audit per group, at most 32 files and a 16 MiB read cap. Method: planted-fault audit on the Malpedia corpus.

![Horizontal bars comparing hunt wall time and queue dispatch rate before and now, with grey bars for before, violet bars for now, value labels on each bar and the unit in the title](../img/perf-hunt-time.svg)

*Notice that the queue can hand out work far faster than a worker can scan it, so the hunt time comes from scanning rather than from dispatch.*

## Scan speed

- Worker CPU per file, 56,289 benign files, CPU pinned, measured in a cloud container (estimate): 155 us in an early loaded run, 91.5 us in a quiet control, 70.6 us on dev and 55.2 us after the fix; the gate was 60 us. Syscalls per file fell from 16.04 to 7.48. Read and scan throughput stayed near 1.27 GiB/cpu-s. Method: taskset pinning and strace -c.
- Retrohunt-shaped scan over the signator pack of 1,687 rules, measured in a cloud container (estimate): 2.6 GiB/cpu-s now with YARA-X against 0.6 GiB/cpu-s before with libyara. Compiling once and reusing the Scanner reached 457 files/cpu-s on the 1,687-rule pack, against 113 for libyara and 59 for naive compile per batch. Method: 500-file batches, CPU time.
- GIL and zero-copy patch, 1,500 Malpedia files / 1.54 GB, signator 1,687 rules, measured in a cloud container (estimate): stock with 4 threads gave 174 files/s; patched mmap with 4 threads gave 743 files/s (about 3.8x) and used 40 to 55% less memory than 4 processes. Method: threaded scan throughput and memory samples. Requires Python 3.11 or newer.
- Slow rules, Yara-Rules full set on 100 Malpedia files / 40.2 MB, measured in a cloud container (estimate): 117.05 s before; removing the top 3 rules gave 2.49 s, so 3 of 12,911 rules caused 97.9% of rule time. Rewrites cut 94.4 s to 2.23 s (42x), 8.41 s to 0.89 s (9.5x) and 3.36 s to 1.13 s (3.0x). Method: median of 3. xor patterns are genuinely slow and are routed to the slow lane by the 0.5 CPU-s/GB/rule budget.

![Horizontal bars comparing scan throughput for libyara before and YARA-X now, violet for now and grey for before, with value labels and files or gigabytes per CPU second in the title](../img/perf-scan-speed.svg)

*Notice that the engine change and the reuse of one compiled ruleset move different numbers.*

## Index lookup

- The translator emits exact g4 grams for literals of 4 bytes or more, w4 grams for printable UTF-16LE, g3 only for shorter literals, and a filesize leaf. A rule with no usable gram widens to every file.
- Filesize leaf, measured in a cloud container (estimate), on 4,423 Malpedia files / 2.59 GB in 3 segments: cut candidate bytes 6.4x, took class A hunts routed to sweep from 10 to 0 and cut p95 class A hunt time from 2.5 s to 1.4 s on a busy box. Gate results: class A p95 4.5 s (PASS), cold zero-candidate p50 0.41 s, and 0 false negatives in 43,766 true pairs over 1,840 hunts. Method: paired hunt runs on the gate corpus.
- The translator converted 3,980 of 3,992 rule files and had 0 false negatives on the live index. Signator candidate counts matched for all 1,687 rules: 11,764 total, p50 6, p95 13 and max 490. Method: rule-file corpus compared with the live index on the bench host.
- Cold lookup, measured in a cloud container (estimate): a single gram took p50 0.38 ms and p95 7.6 ms on an 8M-file segment, and 0.23 ms and 0.94 ms on a 1M-file segment. The resolve-then-prefetch change made one cold signator lookup 2.33x faster (CI 2.18 to 2.39) and a warm lookup 1.03x faster, with no index size growth. The read-order change moved p50 and p95 from 33.8 and 79.2 ms to 14.4 and 36.1 ms on a 6.37 GB segment, and bytes read per rule from 25.4 MiB to 1.36 MiB. Method: cold and warm lookup timings.

![Horizontal bars comparing cold lookup latency before and now on large and small segments, violet for now and grey for before, value labels on each bar and milliseconds in the title](../img/perf-lookup.svg)

*Notice that the largest gain comes from reading fewer bytes per rule, not from a faster CPU.*

## Index build and size

- Index build settings are checked against the running code: `mquery-indexer run` keeps 3 generations, uses batches of 100,000 files and 32,768 MiB, merges from 32 segments, polls every 5.0 s, scrubs after 30 days every 600.0 s and needs at least 1,020 bytes per chunk. See [configuration](../reference/configuration.md) for the full list.
- Sample store, on Malpedia and SOREL: per-sample zstd level-3 frames with checksums saved 33.5% on Malpedia and 51.9% on SOREL; decoding used 8.0% and 6.7% of scan CPU. Packs are 1 GiB and named in catalog-id order. Method: sample-store size and decode-cost measurement on the bench host.
- Stringless records cut stored bytes 159x on the first harness and 59x on a later cold-read benchmark; use the later number for disk reads. Method: harness and cold-read benchmark. The later measurement wins.
- Nullable metadata META rules: 2,136 true pairs, 0 missed and 0 extra. Method: metadata rule comparison on the bench host.
- A reference box holds about 24 TB of index beside about 35 TB of samples; that is an estimate, not a measured build. A bad generation can be undone without rewriting the current one, as described in [Operate](../guides/operate.md).

![A chart of index build work and the resulting size on disk, with violet bars for the current builder, grey bars for the old builder, value labels and the unit in the title](../img/perf-build.svg)

*Notice that the current builder reaches a stable set of segments without changing files in place.*

## Shared sweep

- Shared sweep, 6.13 GB SOREL with 516 rules, measured in a cloud container (estimate): the sweep engine reached 866 MB/s against 898 MB/s in-process, a ratio of 0.968 (PASS). An earlier smaller-corpus prototype gave 0.731 (FAIL); the later measurement wins. Method: throughput over the same corpus and rules.
- One shared pass over queued hunts saves about 2.5x at 3 jobs, 5.9x at 10 and 12.6x at 33, from cost-model arithmetic. Method: arithmetic from the cost model, not a production measurement. Sweep batches hold at most 1 GiB or 4,096 files.

![Horizontal bars comparing sweep throughput with a shared pass now and in-process scanning before, violet for now and grey for before, with value labels and MB per second in the title](../img/perf-sweep.svg)

*Notice that the shared engine keeps nearly all of the single-hunt throughput while serving many hunts.*

## Cost and sizing

- Reference box, estimate: about $2,000 to $2,900, 8 to 16 cores, 32 to 64 GB RAM, 2 TB NVMe, 4 x 20 TB HDD, holding about 35 TB of samples and about 24 TB of index, drawing 120 to 200 W. Amortised over 4 years that is $1.3 to $1.9 per TB-month against $23.5 per TB-month for cloud object storage alone. Method: reference build and four-year amortisation.
- Broad sweep curve, measured in a cloud container: SOREL 3.2 + 0.038 x rules^0.58 CPU-s/GB, Malpedia 2.05 + 0.073 x rules^0.48. On 35 TB, 300 to 500 rules take 8 to 11 h on 4 cores and 2 to 2.8 h on 16; 5,927 rules take 16.5 to 22 h on 4 cores and 4 to 5.5 h on 16. Method: fitted curve and planning arithmetic, not a production measurement.

![A chart comparing four-year cost per TB-month for a local reference box and cloud object storage, violet for the local box and grey for the cloud baseline, with value labels and dollars in the title](../img/perf-cost.svg)

*Notice that the gap comes from storage price, not from CPU.*

## Related

- [What changed](what-changed.md)
- [Architecture](architecture.md)
- [Job pipeline and queue](../internals/job-pipeline-and-queue.md)
- [Index](../internals/index.md)
