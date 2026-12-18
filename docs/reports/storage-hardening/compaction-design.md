# Compaction design

Status: **safe compaction and automatic scheduling implemented; full-suite tests PASS; 1 GiB and 10 GiB compaction benchmarks PASS; platform durability and 100 GiB behavior remain unverified**.

## Responsibilities

- `Service.StorageUsage` accounts committed and uncommitted ranges, unique live records, index history, and filesystem allocation where available. Incomplete accounting is a hard blocker.
- `EvaluateAutomaticCompaction` is a pure policy function. Its defaults match the requested 100 MiB reclaim, 20% normal and 50% priority fragmentation, 30-second idle debounce, 10-minute cooldown, and automatic mode enabled. Empty containers and containers up to 64 MiB use a separate 1 MiB reclaim rule. These thresholds remain provisional: available measurements do not establish that they are optimal.
- `AutomaticCompactor` owns one bounded worker and a one-element coalescing change queue per open library. It waits for idle, respects critical operations and session replacement, uses a nonblocking cross-process lock, limits I/O to 32 MiB/s by default, and retries at most three transient failures with bounded exponential delay. It retains an opened session's key context, not a password. Close waits for active operations.
- `CompactWithOptions` and the session variant hold the exclusive collection lock for the full operation. They preflight candidate space plus a 1 MiB reserve, recheck free space while writing, use bounded encrypted-record buffers, authenticate copied payloads and candidate metadata, compare the source snapshot, sync the candidate, atomically rename, sync the parent directory on Unix, and reopen/validate the published file. Cancellation stops before publication. At publication, the operation is no longer cancellable.
- The UI displays storage accounting, automatic state/reason, progress based on bytes and verification stages, cancellation, per-container preferences, and the last result. Manual and automatic operations have distinct contexts; repeated manual starts are prevented.

## Concurrency and lifecycle

The lock spans snapshot reading, copy, verification, and publication. This avoids a stale snapshot overwriting writes but blocks cooperating writers for the entire compaction duration. The duration on production-sized containers has not been measured. A small operation queue avoids goroutine accumulation. Change notifications coalesce. Critical library mutations cancel automatic compaction and are tracked so closing the library waits for their goroutines. The scheduler retries cross-process lock contention only within the configured limit.

Existing readers retain the snapshot associated with their open file handle on tested local behavior. Compaction reads the latest committed generation after acquiring the lock. The session compactor checks that the opened DEK still matches the source; a password rewrap remains compatible, while DEK rotation is rejected. Cross-process lock exclusion is verified with a separate lock-holder process; three processes also completed four session-based compaction rounds each against the same container. Platform-specific open-handle guarantees and exhaustive operation combinations remain untested.

## Temporary files and recovery

Compaction candidates use mode 0600 and collection-path-specific names. After acquiring the collection lock on open, `OpenSession` removes only regular, non-symlink operation candidates belonging to that exact collection path. Successful publication includes file sync and, on Unix, directory sync. Windows directory sync is a no-op in this package. Process-exit tests cover selected publication points; they do not simulate power loss, partial storage writes, directory-sync errors, or hardware failures.

## Measured and unverified behavior

Focused and full local tests verify accounting, disk-space preflight, cancellation/progress, payload verification, session snapshots, scheduler debounce/locking/backoff, and selected publication/crash boundaries. The large-container benchmarks measured 1 GiB and 10 GiB compaction throughput, reclaimed bytes, compacted-file ratio, and sampled Go heap; results are in `benchmark-results.md`. UI verification and unmeasured process RSS, device I/O, and long-lock duration remain open. The 100 GiB workload has not run.
