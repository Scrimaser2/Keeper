# Compaction design

Status: **baseline behavior confirmed; target design pending implementation and fault-injection evidence**.

## Existing behavior

`Service.Compact` takes the collection's exclusive cross-process lock for the full operation. `compactStreamV3` opens the source, reads the current index, creates a sibling temporary file (`os.CreateTemp`, mode 0600), copies and authenticates each live encrypted record, writes a fresh checkpoint, syncs through the final commit seal, closes the files, then atomically renames the candidate over the collection. A failure before rename leaves the original path untouched; ordinary error paths remove the temp file. Existing file handles continue to refer to the old inode/snapshot on supported platform semantics.

There is no disk-space check, progress/cancel API, directory sync, startup temp recovery, or compaction operation state in this baseline. The implementation uses bounded chunk readers, but no explicit I/O throttle. The lock prevents cooperating writers from changing the generation while compaction runs; it also means writers wait for the full copy/verification duration.

## Target responsibilities

1. `StorageUsage`: read bounded metadata and produce accounted ranges plus explicit unknown bytes.
2. `CompactionPolicy`: pure decision function over usage, settings, last-run time, idle state, and blockers.
3. `CompactionScheduler`: one bounded worker per active container, debounce/cooldown, bounded retries for transient errors, lifecycle cancellation.
4. `Compactor`: snapshot, space preflight, copy live records, validate candidate, sync, revalidate generation, publish atomically, sync containing directory where supported, clean temp on failure.
5. `OperationState`: operation/container IDs, stage, processed bytes, cancellability boundary, wait reason, and terminal result.
6. UI: display storage and operation state; no compaction policy in GUI callbacks.

## Concurrency choice

Keep the current full-duration exclusive lock until an optimistic protocol has a proven generation check and no-lost-update test. Do not stop a user's critical operation to honor the priority threshold. Manual compaction bypasses policy thresholds but not integrity, disk-space, lock, or crypto-context requirements. Reads may keep their current snapshot only where the platform's open-handle contract is tested.

## Initial policy (configurable)

Use the requested defaults as starting values: reclaimable bytes 100 MiB, regular fragmentation 20%, priority 50%, idle debounce 30 s, auto cooldown 10 min, automatic mode enabled. Add explicit exceptions for small containers and an empty live set. Do not tune from the one baseline microbenchmark. Mark the policy provisional until representative local compaction benchmarks exist.

## Publication boundary

Before rename: all failures must leave the source path and confirmed contents intact and remove the candidate on normal cleanup. At rename: verify candidate structure, active entries, tags, hashes/AEAD, and current generation under the lock. After rename: report success only after required syncs and reopening/validating the published path; ambiguous sync failures require an explicit uncertain/failed result and recovery inspection.

## Unresolved design points

- Portable free-space query and APFS allocated-size measurement.
- Cancellation semantics during record copy versus non-cancellable publication.
- Recovery policy for abandoned sibling temp files without deleting another live process's file.
- Retry classification and persistence of auto-compaction settings.
- Whether `fsync` on parent directories is available/reliable on each supported platform.
