# Performance

This page collects the measurements behind mquery's design. Each one gives the number, what was measured and where, so you can judge how far it carries.

!!! info "In short"
    - On the same machine and 2,000 malware files, 2.0 built its index 27 times faster than 1.6, whose time includes merging it into one, and answered a first search about 15 times faster, with the same matches. On 40,000 small files the same two were 33 and 5 times faster.
    - The leased Postgres queue made a 20,000-file hunt about 4.9 times faster than Redis and rq on the same host.
    - A worker spends about 55 us of CPU per benign file instead of about 1,190 us, measured on two different hosts.
    - Reserved workers keep a selective hunt near its solo time while broad hunts run. Most numbers come from a 4-vCPU cloud container and are estimates.

## How we measure

- **Cloud container:** 4 shared vCPU Xeon at 2.10 to 2.30 GHz, about 15 GiB RAM, SSD storage. Numbers taken there are marked "measured in a cloud container (estimate)", because the CPU is shared.
- **Quiet box:** a host with load below about 1.5. Runs under load above 2 were thrown away.
- **Before:** the old design, with Redis and rq, libyara, yaramod and the C++ ursadb daemon over ZMQ.
- Where several runs were taken, the headline is the median. When two measurements of the same thing disagree, the later one wins and is the one shown.

## Hunt and queue

![Two pairs of horizontal bars, grey for before and violet for now: the 20,000-file hunt falls from 20.81 s to 4.21 s and the Malpedia broad hunt from 4.06 s to 3.16 s](../img/perf-hunt-time.svg)

*Notice that the gain is largest on the many-file hunt, where the old design paid a fixed cost for every 50-file batch.*

- **1.6 against 2.0:** both complete systems ran on one 4-vCPU cloud container (estimate) with four workers each, on two sets of files: 2,000 Malpedia files (2.16 GiB) and 40,000 files of at most 1 MiB from a Linux install (0.54 GiB). The files had been read once beforehand. Fifty signator rules and two broader ones went through the web API three times in each of two separate runs. Every search matched the same files, by content, in both. Every median below is over the two runs.

    | Median search time | Malware, 1.6 | Malware, 2.0 | Small files, 1.6 | Small files, 2.0 |
    | --- | --- | --- | --- | --- |
    | A signator rule, first search | 0.53 s | 0.036 s | 0.14 s | 0.026 s |
    | A signator rule, searched again | 0.53 s | 0.020 s | 0.15 s | 0.015 s |
    | A common DOS header string, first search | 2.3 s | 0.14 s | 0.20 s | 0.076 s |
    | The same string, searched again | 2.4 s | 0.074 s | 0.20 s | 0.033 s |
    | `MZ` at offset 0, first search, reads every file | 3.1 s | 0.20 s | 11.6 s | 0.26 s |

    The string matches 1,428 of the malware files and 4 of the small ones. The gain is smallest where the index leaves almost nothing to scan, because most of that search is checking and saving the rule.

    | Indexing the same files | Malware, 1.6 | Malware, 2.0 | Small files, 1.6 | Small files, 2.0 |
    | --- | --- | --- | --- | --- |
    | All files searchable | 57 s | 5.2 s | 31 s | 3.5 s |
    | And merged into one index | 141 s | not needed | 113 s | not needed |
    | Index on disk | 2,339 MiB | 1,746 MiB | 1,045 MiB | 357 MiB |

    The searches ran on the merged 1.6 index, which is its fastest, so the headline counts the merging too.
- **Where 2.0's time goes:** a signator rule's first 0.036 s on the malware is about 0.022 s of checking and saving the search and 0.008 s of index lookup. Scanning takes about 2 ms, because the index leaves 76 candidates over all 50 rules, where 1.6's leaves 339. A repeat skips the compile and reuses the earlier results for files that haven't changed.
- **With mquery's own sample store:** indexing the malware took 18 s, because every file is also compressed and copied, and the first search of the DOS header string took 1.2 s, because the store decompresses every file it reads. A repeated search reuses the earlier results and takes as long as without the store.
- **Queue and workers alone:** 20,000 small synthetic files, four workers, 20.81 s before and 4.21 s with the new queue and workers (4.9x). A broad hunt over Malpedia took 4.06 s before and 3.16 s now (1.29x). Both runs used libyara and the old index on the same busy host, so this is the queue and worker change alone, measured in a cloud container (estimate).
- **Where the old time went:** one old agent scanned 56,355 benign files (3.83 GiB) in 79.24 s, 711 files/s, on the quiet box. Only about 41% of its CPU was libyara rule matching. The rest was per-batch overhead: a fork, a new database connection, five SQL round trips, a rule compile and a pop, about 0.7 ms per file against about 0.5 ms of scanning.
- **Dispatch alone:** a harness that only hands out 50-file batches to four workers measured 24 batches/s for Redis and rq, 448 for the leased Postgres table with synchronous commit, and 2,249 without it. mquery commits leases and heartbeats without waiting for the disk and results with it, so its rate lies between the two.
- **Fault tolerance:** rq lost 15 of 20 batches when a worker host was killed. In a one-hour chaos run the leased queue served 764,705 batches (212.4/s) to 32 workers through 1,763 `kill -9` signals and 59 cancels, with 0 lost and 0 delivered twice, measured in a cloud container (estimate).
- **Streaming candidates:** a sweep over one million files used to load every candidate path at once. Streaming them in ranges cut peak memory from 522.4 MB to 2.9 MB and time to the first batch from 12.97 s to 0.16 s, measured in a cloud container (estimate). Both runs are of the new design, before and after this change.

![Three horizontal bars for dispatched 50-file batches per second: 24 for Redis and rq in grey, 448 and 2,249 for Postgres with and without synchronous commit in violet](../img/perf-dispatch.svg)

*Notice that even the slowest Postgres setting hands out batches about 18 times faster than rq did.*

## Scan speed

![One pair of horizontal bars for worker CPU per benign file: 1,190 us before in grey and 55 us now in violet](../img/perf-scan-cpu.svg)

*Notice that most of the drop is overhead that no longer exists, not faster matching. The two runs were on different hosts.*

- **Worker CPU per file:** 1,125 to 1,190 us before on 56,355 benign files (quiet box). Now 55.2 us on 56,289 benign files with the worker pinned to one CPU, down from 70.6 us after a fix to the read path; syscalls per file fell from 16.04 to 7.48. Measured in a cloud container (estimate).
- **Engine:** on Malpedia signator candidates, one thread including reads, YARA-X scanned 1.08 GiB/s and libyara 0.44 GiB/s. A later run of the current worker reached 1.26 GiB per CPU second, measured in a cloud container (estimate).
- **Threads:** the patched YARA-X build that releases the GIL and scans memory-mapped files gave 743 files/s with 4 threads against 174 for the stock build (1,500 Malpedia files, 1,687 signator rules), and used 40 to 55% less memory than 4 processes. Measured in a cloud container (estimate). It needs Python 3.11 or newer.
- **Slow rules:** on 100 Malpedia files the full Yara-Rules set took 117.05 s; 3 of its 12,911 rules caused 97.9% of that time. A slow rule hurts every hunt that shares its batch, which is why slow rules can be given a sweep of their own (see [Admission and lanes](../internals/admission-and-lanes.md)).

![One pair of horizontal bars for scan throughput on the same files and rules: 0.44 GiB/s for libyara in grey and 1.08 GiB/s for YARA-X in violet](../img/perf-scan-speed.svg)

*Notice that the engine alone gives about 2.5 times; the larger per-file gain above comes from removing overhead.*

## Selective hunts beside broad ones

![Three pairs of horizontal bars for selective hunt p50 latency, grey with lanes off and violet with two of four workers reserved: alone 0.116 and 0.114 s, behind one broad hunt 1.292 and 0.113 s, behind two 0.763 and 0.132 s](../img/perf-lanes.svg)

*Notice that with reserved workers the selective hunt takes the same time whether broad hunts run or not.*

- With lanes off, a selective hunt submitted while one broad hunt ran took 1.292 s p50 instead of 0.116 s alone. With two of four workers reserved it took 0.113 s. Measured in a cloud container (estimate).
- The price is broad throughput: four broad hunts at once took 7.41 s instead of 5.00 s with the reservation on, about 1.5 times longer.
- In the old design the same effect was far larger: on the quiet box a 0.70 s selective hunt took 14.27 s p50 behind one broad hunt and 35.59 s behind two.

## Translation and correctness

- **No missed files:** on 4,423 Malpedia files in 3 segments, the index kept all 43,766 true file and rule pairs of four rule packs. Separately, 1,840 complete hunts missed none of their 3,108 pairs. Measured in a cloud container (estimate).
- **Coverage:** YARA-X parsed and translated 3,980 of 3,992 public rule files; the other 12 are rejected with an error.
- **File size in the index query:** sending a rule's `filesize` condition to the index cut candidate bytes 6.4 times, took the broad hunts sent to the sweep lane from 10 to 0 and the p95 hunt time from 2.5 s to 1.4 s on a busy box, measured in a cloud container (estimate).
- **Canaries:** on 4,051 Malpedia files the auditor found 13 of 13 planted faults with its relaxed sampling and 0 of 13 with uniform sampling.
- **Metadata records:** rules with no strings, checked against stored file metadata, matched 2,136 true pairs with 0 missed and 0 extra over 26,534 files. They read far fewer bytes but were 1.4 to 2.2 times slower in wall time, so they are off by default.

## Chunked index

- **Method:** 2,000 held-out SOREL files (1.02 GB, files up to 500 KB compressed), indexed with an earlier index format as plain segments and as chunked segments at 4 KB and 1,020-byte chunks. Each public rule file was translated with `near` spans of 256 bytes, run against the segments, and checked against one YARA-X pass over every file. Candidate bytes are the sizes of the selected files, summed over the rules. Measured in a cloud container (estimate).
- **Signator rules:** 1,687 rules selected 4.23 times fewer candidate bytes at 4 KB chunks and 5.06 times fewer at 1,020 bytes. With the current format a chunked index of `/usr/bin` is 1.9 times as large as a plain one ([ursadb Limits](https://r0ny123.github.io/ursadb/reference/limits/#costs-to-plan-for)). No true match was missed.
- **Other rule sets:** protections-artifacts gained 1.6 to 1.7 times, signature-base and Yara-Rules (first 400 files) about 1.05 times: their extra candidates come from short or common strings that `near` cannot narrow.
- **Unpacked malware families:** on 1,273 Malpedia files, signator rules selected 2.14 times fewer candidate bytes at 4 KB chunks.

## Livehunt and keep-live

- **Rule edits:** recompiling a full rule set blocked a worker for 5.5 s at 11,000 rules and 7.9 s at 14,000. A delta compile of the changed rules takes 22 to 85 ms, and an edit now blocks a worker for 0.13 s instead of 8.8 s at 14,000 rules.
- **Livehunt chaos:** 300 files, three workers, 20 `kill -9` signals, one Postgres restart and one rule edit gave 300 outcomes, 0 missing and 0 duplicates, measured in a cloud container (estimate).
- **Keep-live:** rerunning a finished hunt on each new index generation gave 0 differences from a fresh hunt over 5 rounds, reading a median of 107 times fewer bytes and running about 4 times faster, measured in a cloud container (estimate).

## Storage

- **Sample store:** zstd level 3 frames with checksums saved 33.5% of disk on Malpedia and 51.9% on SOREL. Decoding cost 6.9 to 9.1% of scan CPU in that test. A search with one simple rule spends most of its CPU on it. Stored and raw files gave 0 differences in results.
- **Shared sweep:** batching many hunts into one pass over 6.13 GB of SOREL with 516 rules ran at 0.968 of the in-process scan rate. Cost-model arithmetic puts one shared pass at about 2.5 times cheaper than separate passes for 3 hunts, 5.9 times for 10 and 12.6 times for 33.

## Cost and sizing

![One pair of horizontal bars for sample storage cost per TB-month: 23.5 dollars for cloud object storage in grey and at most 1.9 dollars for an owned box in violet](../img/perf-cost.svg)

*Notice that the cloud figure is object storage alone, before any compute.*

- **Reference box (estimate):** 8 to 16 cores, 32 to 64 GB RAM, a 2 TB NVMe disk and 4 x 20 TB hard disks, about $2,000 to $2,900, drawing 120 to 200 W. It holds about 35 TB of samples and about 24 TB of index. Written off over 4 years that is $1.3 to $1.9 per TB-month.
- **Broad sweep time (estimate):** CPU seconds per GB fit 3.2 + 0.038 x rules^0.58 on SOREL and 2.05 + 0.073 x rules^0.48 on Malpedia. On 35 TB, 300 to 500 rules take about 8 to 11 hours on 4 cores and 2 to 2.8 hours on 16. These are arithmetic from the fitted curves, not a production run.

## Related

- [What changed](what-changed.md)
- [Job pipeline and queue](../internals/job-pipeline-and-queue.md)
- [Scan workers](../internals/scan-workers.md)
- [Run the benchmark](../guides/benchmark.md)
