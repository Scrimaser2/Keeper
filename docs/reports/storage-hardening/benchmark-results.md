# Benchmark results

Status: **NOT RUN for post-change comparison**.

No storage implementation has changed yet in this phase. The only measured result is the initial one-iteration 8 MiB stream-read microbenchmark in `benchmark-baseline.md`. It does not validate the proposed 100 MiB threshold, automatic policy, compaction throughput, peak RSS, UI responsiveness, 100,000-entry replay, or the 500 MiB target.

After implementation, rerun identical baseline commands plus paired tests for index replay, accounting latency, compaction, and repeated import/delete cycles. Record all iterations, median/min/max/spread, fixture seed/checksums, OS/Go/CPU, filesystem, commit SHA, and separate cold/warm runs. Mark unavailable 10/100 GiB scenarios NOT RUN rather than extrapolating.
