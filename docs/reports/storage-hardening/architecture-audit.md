# Architecture audit — Phase 0

Status: **completed for the inspected paths; audit remains in progress for the full specification**.

## Scope and reproducibility

- Repository: `Scrimaser2/Keeper` (`photovault` Go module).
- Base: `origin/main`, commit `dead7ba7ae7dae31e628d83fe0dda418ec009425`.
- Audit date: 2026-12-11.
- Commands and exact evidence are recorded in `benchmark-baseline.md` and the test `TestPVLT0003DeleteRetainsPayloadUntilCompaction`.
- Recent history inspected: PVLT0003 commit/key rotation hardening (`dead7ba`), deltas/checkpoints (`64b2db2`), wrapped DEK (`6903f13`), authenticated transaction payloads (`688ac55`), append-only storage (`37a4561`).

## Confirmed findings

1. **Deleting PVLT0003 data does not reclaim payload bytes.** `Service.Delete` routes through `rewriteStreamWithTags`; the PVLT0003 branch appends a transaction. The new delta contains a tombstone; it leaves the encrypted item record in place. The regression/audit test measured 1,704,461 bytes before delete, 1,704,761 after delete, and 338 after compaction for a deterministic 1,572,864-byte payload. This confirms logical deletion and physical reclamation are separate.
2. **Replacement and successive imports append.** `Service.Create` opens lazy readers for new source files and calls `appendStreamV3Transaction`; existing payloads are referenced at their previous offsets. Replacing a path with changed bytes therefore makes the former block unreachable until compaction.
3. **Deduplication does not create shared block references.** Import tracks SHA-256 values and skips a duplicate file before writing it. The current index has per-path entries and rejects overlapping active record ranges. A future accounting implementation must not infer shared blocks from equal hashes; the current writer avoids writing the duplicate and does not add a path reference to the same block.
4. **Metadata and tags append index commits.** Tag and metadata operations ultimately call `rewriteStreamWithTags`, whose PVLT0003 path appends an index transaction without copying payloads. Index deltas are checkpointed as full snapshots every 32 commits (`streamV3CheckpointInterval`). Older commits remain in the file until compaction.
5. **Explicit compaction already exists.** `Service.Compact` holds `lockCollection` and calls `compactStreamV3`. The compactor copies only current live entries, verifies each copied encrypted record by reading/decrypting it, writes a fresh checkpoint, syncs the output through the final commit seal, closes files, and renames the temporary file over the original. Existing sessions retain their opened file handle as a snapshot. There is no free-space preflight or explicit parent-directory sync in this path. These omissions are audit findings, not proof of data loss.
6. **Cross-process write locking exists.** Unix uses `flock(LOCK_EX)` on a sibling `.lock` file; the Windows implementation has a separate platform lock path. Compaction holds the same lock for its whole operation, so the existing design is blocking rather than optimistic. The current tests include a two-process writer scenario.
7. **Index replay allocates and serializes repeatedly.** `readStreamV3CommitAtDepth` recursively opens deltas, builds maps, sorts entries, marshals a snapshot, then parses it again; its recursion is bounded by the 32-commit checkpoint interval. This is directly confirmed in source. No replay benchmark existed in `make bench` at baseline.
8. **Finding the latest commit can read the entire file.** `findLatestStreamV3Commit` scans backward in 64 KiB chunks until it finds a valid footer/seal. A normally completed sealed commit is at EOF, so a fixed-position probe could avoid that scan while retaining the current recovery scan as fallback. This is a confirmed inefficiency; a format change is not required for this optimization.
9. **Security-tab operations can overlap.** `newSecurityForm` starts a new goroutine on every click, with no shared operation state, cancellation, progress, or stale-container guard. It reports only a final string. The form does not show storage statistics or auto-compaction settings.
10. **Temporary viewer plaintext has partial lifecycle handling.** `internal/media/viewer.go` creates private temporary directories and files and removes them after helper completion. Startup recovery, ownership tracking across instances, and an explicit active-session registry are absent in the inspected code. Do not claim physical erasure on APFS/SSD.

## Confirmed versus unconfirmed assumptions

- **Confirmed:** a logical delete does not reduce the PVLT0003 file; explicit compaction reclaims dead payload bytes.
- **Not present as a current mechanism:** mass-delete API/batching; policy scheduler; storage-space accounting; cancellation/progress model for compaction; crash fault-injection harness; tail locator.
- **Deduplication assumption corrected:** duplicate inputs are skipped by content hash; there are no shared active block references in the current writer.
- **Not yet established:** precise behavior of every migration and key-slot crash boundary; APFS allocated-byte accuracy; 10/100 GiB production-shaped workloads; sustained memory under concurrent viewing and compaction.

## Baseline verification

- `go test ./...`: PASS.
- `go test -race ./...`: PASS.
- `go vet ./...`: PASS.
- Existing `make bench`: PASS; one 8 MiB streaming-read microbenchmark. Full sample is in `benchmark-baseline.md`.
- `make fuzz`, local app build, real-app UI inspection, fault injection, and requested large-load matrix: NOT RUN at Phase 0.

## Risks to resolve before broad claims

- Compaction has no disk-space preflight and no parent-directory sync after rename.
- A crash/failure injected at the rename or directory-sync boundary is not covered by existing tests.
- Auto-compaction must not keep an open password string solely for background work; it should use the already-open session's cryptographic context or require a foreground action.
- Full historical accounting must be metadata-only and explicitly classify malformed/uncommitted ranges as unknown; it must not claim exactness after a broken history chain.
- The benchmark environment reports `GOARCH=amd64` under a Darwin arm64 kernel. It is not evidence of testing on an Intel Mac.
