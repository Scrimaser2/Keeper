# Benchmark results

Status: **local microbenchmarks and repeated 1/10 GiB compaction samples PASS; policy thresholds remain provisional and 100 GiB, RSS, device I/O, and production-scale responsiveness remain unvalidated**.

## Replay comparison

The focused workload opens the same PVLT0003 fixture with 31 commits (30 deltas after the initial snapshot). It includes PBKDF2 key derivation and container open, so it is not an isolated replay-only measure. The pre-optimization result was captured before the single-map replay change with one iteration; the changed measurement uses three independent one-iteration runs. Both used Darwin 25.3.0, Go 1.25.0, `darwin/amd64`, and `VirtualApple @ 2.50GHz`.

| State | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| Before, one sample | 621,457,958 | 8,069,176 | 251,000 |
| After, three samples | 289,238,125; 289,857,833; 280,490,292 | 8,060,920 | 250,641 |

The three changed samples average approximately 286.5 ms/op, about 54% below the one-sample baseline. Allocated bytes decreased by about 0.1% and allocation count by about 0.14%. The timing comparison is suggestive, not statistically conclusive: only one baseline iteration exists, and PBKDF2 dominates both measurements. The replay change did not alter the on-disk checkpoint interval or add a tail locator.

## Current local `make bench`

The command used `BENCHTIME=1x`, `BENCHCOUNT=3`, and `LOAD_FILE_COUNT=1000`:

| Workload | ns/op samples | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkStreamReadSampledHeap` (8 MiB) | 604.6M; 439.5M; 386.2M | 25,129,304 | 250,239–250,240 |
| `BenchmarkStreamV3IndexOpen8MiB` | 299.5M; 354.1M; 286.7M | 8,023,600 | 250,191 |
| `BenchmarkStreamV3IndexOpen31CommitDeltaChain` | 289.2M; 289.9M; 280.5M | 8,060,920 | 250,641 |
| `BenchmarkStorageUsageFiles` (1,000 files) | 298.0M; 338.7M; 288.5M | 11,220,424–11,220,616 | 254,202–254,204 |

For context, the baseline 8 MiB stream-read sample was 530.3M ns/op, 25,187,368 B/op, 250,170 allocs/op, and 5,523,936 B sampled heap delta. The changed run had a similar 5,523,600 B sampled heap delta and noisy timings; no stream-read improvement is claimed. Prior 1,000-file accounting samples used a different benchmark setup and are not an apples-to-apples comparison.

## Large-container compaction

`make large-bench` builds two reproducible files from a fixed PRNG seed, imports them into a real PVLT0003 container, deletes one file, times compaction only, then verifies the resulting container and file hashes. Fixture creation and post-compaction verification are outside the timed interval. The benchmark reports logical container shrink, filesystem-allocated bytes reclaimed where available, output-file size per live plaintext byte (`file-write-amp`), and sampled Go heap from progress callbacks. This is not a block-device I/O counter or process RSS measurement.

Environment: Darwin 25.3.0, Go 1.25.0, `darwin/amd64`, `VirtualApple @ 2.50GHz`, `GOMAXPROCS=2`; free disk before the 10 GiB run was 46–47 GiB. Three one-iteration runs per size used the same seed. Each run passed `Service.Verify` after publication.

| Payload; live after delete | Compact duration samples | Median (min–max) | Throughput samples | Median (min–max) | Logical bytes before → after | Allocated bytes reclaimed samples | Sampled peak Go heap median |
|---|---|---:|---|---:|---|---|---:|
| 1 GiB; 512 MiB | 6.906; 9.023; 8.846 s | 8.846 s (6.906–9.023) | 74.15; 56.75; 57.88 MiB/s | 57.88 MiB/s (56.75–74.15) | 1,073,775,494 → 536,887,759 (536,887,735 reclaimed) | 549,437,440; 537,903,104; 541,048,832 | 5,400,064 B |
| 10 GiB; 5 GiB | 66.942; 59.526; 76.512 s | 66.942 s (59.526–76.512) | 76.49; 86.01; 66.92 MiB/s | 76.49 MiB/s (66.92–86.01) | 10,737,746,826 → 5,368,873,424 (5,368,873,402 reclaimed) | 5,367,660,544; 5,367,660,544; 5,366,349,824 | 8,565,552 B |

Every run reported a `file-write-amp` of 1.000031, meaning the compacted container's logical size was 1.000031× the surviving plaintext size. It does not account for reads, filesystem metadata, snapshots, or device-level write amplification. Sampled Go heap stayed below 10 MiB in these runs; `sysctl hw.memsize` was denied, and no RSS sampler was available. This heap sample does not prove a 500 MiB process RSS ceiling.

An additional 10 GiB run under `GOMEMLIMIT=500MiB` passed setup, compaction, and verification: 126.457 s, 40.49 MiB/s, 5,368,873,424 compacted-file bytes, and 6,458,280 B sampled peak Go heap. It is a single constrained sample; the three-run table above remains the comparable timing set.

A follow-up 1 GiB run on 2026-12-15 completed three samples with `GOMEMLIMIT=500MiB`; each run passed post-compaction `Service.Verify`. Compaction durations were 7.191, 7.686, and 8.251 s (median 7.686 s); throughput was 71.20, 66.62, and 62.05 MiB/s (median 66.62 MiB/s). Allocated bytes reclaimed were 545,243,136; 542,097,408; and 553,631,744, with sampled peak Go heap from 5,402,936 to 8,552,360 B. These are separate constrained samples, not replacements for the original table. The test-space preflight reported 17,982,568 KiB free; the task-specific Go cache and fixture directory were removed after the run.

Separate constrained load runs exercised 10,000 and 100,000 small files with `GOMAXPROCS=2`, `GOMEMLIMIT=500MiB`, and `-benchtime=1x`. `BenchmarkStorageUsageFiles` measured 414.5 ms / 42,321,472 B/op / 290,515 allocs at 10,000 files, and 1,216.0 ms / 335,866,848 B/op / 652,786 allocs at 100,000 files. Allocation bytes are cumulative per operation, not peak memory; the 100,000-file case passed under the configured Go memory limit.

Reproduce the compaction matrix with:

```sh
make large-bench COMPACTION_BENCH_BYTES=1073741824 LARGE_TEST_MAX_BYTES=4294967296 LARGE_BENCH_COUNT=3
make large-bench COMPACTION_BENCH_BYTES=10737418240 LARGE_TEST_MAX_BYTES=34359738368 LARGE_BENCH_COUNT=3
```

## Limits

These are local synthetic workloads on a virtualized amd64 process, not production or Intel Mac evidence. The 100 GiB run was NOT RUN: the workload's conservative disk budget is 314,834,944 KiB (about 300.25 GiB) plus headroom. Its 2026-12-15 `make large-bench` preflight found 17,298,384 KiB (about 16.5 GiB) available and exited before running the benchmark; after cleanup, `df -h` reported 16 GiB free. The earlier 10 GiB benchmark session had 46–47 GiB free. On 2026-12-15 the user instructed that no further container-size tests be run; no more size runs are planned unless that instruction changes. Peak RSS, CPU time, device I/O bytes, long-lock duration, repeated import/delete growth, cold/warm splits, and UI responsiveness remain NOT RUN. The 100 MiB reclaim threshold and 20%/50% fragmentation thresholds remain provisional because this measurement set does not establish policy quality. Do not extrapolate beyond the measured container sizes and file profiles.

Reproduce the microbenchmarks with `make bench`; adjust `BENCHCOUNT`, `BENCHTIME`, `LOAD_FILE_COUNT`, `TEST_MAX_BYTES`, and `TEST_DATA_DIR` as needed. Large compaction workloads use the separate `large-bench` target and disk-space budget.
