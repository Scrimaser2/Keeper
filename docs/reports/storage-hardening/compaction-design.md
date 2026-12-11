# Compaction design

Status: **manual safe-compaction hardening implemented; focused tests PASS; crash-injection and automatic scheduling remain open**.

## Existing behavior

`Service.Compact` takes the collection's exclusive cross-process lock for the full operation. `compactStreamV3` opens the source, reads the current index, creates a sibling temporary file (`os.CreateTemp`, mode 0600), copies and authenticates each live encrypted record, writes a fresh checkpoint, syncs through the final commit seal, closes the files, then atomically renames the candidate over the collection. A failure before rename leaves the original path untouched; ordinary error paths remove the temp file. Existing file handles continue to refer to the old inode/snapshot on supported platform semantics.

The current implementation adds exact accounting preflight, a 1 MiB bounded reserve, repeated free-space checks, byte progress, cancellation during copy/verification, and a non-cancellable publication stage. It copies bounded encrypted-record chunks, authenticates every candidate payload, compares candidate metadata with the source snapshot, syncs the candidate, checks the source generation, atomically renames, syncs the parent directory on Unix, and reopens/validates the published result. Temporary candidates are mode 0600 and are removed on ordinary error/cancellation paths. Windows currently has no directory fsync implementation in this package; do not claim parent-directory durability there.

The lock still covers the full operation. A source-size/modtime/inode recheck under the cooperative cross-process lock prevents publication over an observed changed snapshot, but systematic hostile external replacement and power-loss behavior are not established. No startup cleanup scans for abandoned temp files yet, because safe ownership/age detection is still unresolved.

## Target responsibilities

1. `StorageUsage`: read bounded metadata and produce accounted ranges plus explicit unknown bytes.
2. `CompactionPolicy`: pure decision function over usage, settings, last-run time, idle state, and blockers.
3. `CompactionScheduler`: one bounded worker per active container, debounce/cooldown, bounded retries for transient errors, lifecycle cancellation. **Not implemented.**
4. `Compactor`: snapshot, space preflight, copy live records, validate candidate, sync, revalidate generation, publish atomically, sync containing directory where supported, clean temp on failure. **Implemented; crash-fault coverage pending.**
5. `OperationState`: operation/container IDs, stage, processed bytes, cancellability boundary, wait reason, and terminal result.
6. UI: display storage and operation state; no compaction policy in GUI callbacks.

## Concurrency choice

Keep the current full-duration exclusive lock until an optimistic protocol has a proven generation check and no-lost-update test. Do not stop a user's critical operation to honor the priority threshold. Manual compaction bypasses policy thresholds but not integrity, disk-space, lock, or crypto-context requirements. Reads may keep their current snapshot only where the platform's open-handle contract is tested.

## Initial policy (configurable)

Use the requested defaults as starting values: reclaimable bytes 100 MiB, regular fragmentation 20%, priority 50%, idle debounce 30 s, auto cooldown 10 min, automatic mode enabled. Add explicit exceptions for small containers and an empty live set. Do not tune from the one baseline microbenchmark. Mark the policy provisional until representative local compaction benchmarks exist.

## Publication boundary

Before rename: all failures must leave the source path and confirmed contents intact and remove the candidate on normal cleanup. At rename: verify candidate structure, active entries, tags, hashes/AEAD, and current generation under the lock. After rename: report success only after required syncs and reopening/validating the published path; ambiguous sync failures require an explicit uncertain/failed result and recovery inspection.

## Unresolved design points

- APFS allocated-size semantics are filesystem-reported and may not equal exclusive physical allocation for clones/snapshots.
- Cancellation is honored through candidate verification and stops at atomic publication.
- Recovery policy for abandoned sibling temp files without deleting another live process's file.
- Retry classification and persistence of auto-compaction settings.
- Directory fsync currently exists on Unix and is a documented no-op on Windows; power-loss guarantees are unverified.

Focused local tests passing: `TestPVLT0003CompactionDropsDeletedPayload`, `TestCompactionCancellationAndByteProgress`, `TestCompactionFreeSpacePreflight`, `TestCompactionPreservesExistingReadSession`, `TestStorageUsagePVLT0002Compatibility`, and `TestCompactionRejectsDamagedLivePayload`. Run the full suite before accepting this phase. The measured full-lock duration for production-sized containers is NOT RUN.
