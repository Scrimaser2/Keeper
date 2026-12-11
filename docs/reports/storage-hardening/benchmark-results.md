# Benchmark results

Status: **preliminary Phase 1 measurements captured; no defensible performance improvement established**.

The accounting and compaction implementation has changed. The original 8 MiB streaming-read benchmark is not an apples-to-apples check of accounting or compaction, and its single iteration is noisy. Paired single-iteration repeats of that workload measured 388.6/369.9 ms (baseline/changed), while three-iteration runs ranged 346.8–363.6 ms on baseline and 344.3–457.9 ms on the changed branch. These samples do not establish an improvement or regression.

The added microbenchmarks measure index opening of an 8 MiB fixture and accounting of 1,000 files. Three `-benchtime=3x -count=3` samples were:

| Workload | ns/op samples | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkStreamV3IndexOpen8MiB` | 281.3M, 325.2M, 356.2M | ~8,007,4xx | 250,062 |
| `BenchmarkStorageUsage1000Files` | 297.5M, 296.6M, 293.5M | ~10,798,8xx | ~258,194 |

The index-open benchmark includes PBKDF2 key derivation every iteration; it does not isolate index replay. The storage-usage benchmark also derives the password key and parses authenticated history. Neither has a same-workload baseline yet. These timings are measurement evidence only, not a basis for tuning policy. The 100 MiB reclaim threshold, 20%/50% fragmentation thresholds, automatic policy, compaction throughput, peak RSS, UI responsiveness, 100,000-entry replay, and 500 MiB target remain unvalidated.

Environment: Darwin 25.3.0, Go 1.25.0 `darwin/amd64`, `VirtualApple @ 2.50GHz`; see `benchmark-baseline.md` for the limited host details. Compaction throughput, lock hold time, RSS, large fixtures, repeated import/delete cycles, cold/warm split, and paired pre-change accounting baseline remain NOT RUN. Do not extrapolate 10/100 GiB behavior.
