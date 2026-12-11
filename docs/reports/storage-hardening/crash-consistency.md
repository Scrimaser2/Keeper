# Crash consistency

Status: **baseline tests passed; systematic fault injection NOT RUN**.

## Evidence present at baseline

- `TestPVLT0003AppendRecoversCommittedSnapshot` covers an incomplete appended tail followed by a later write/reopen.
- `TestPVLT0003UnsealedFooterIsTreatedAsIncompleteTail` covers an unsealed commit footer.
- `TestPVLT0003CorruptFooterSignatureIsNotTreatedAsIncompleteTail` covers a damaged complete footer.
- `TestConcurrentWritesFromProcesses` covers cooperating process writers.
- `TestSessionKeepsSnapshotAcrossWrite` covers a read session across append/write.
- `TestCompactionRejectsDamagedLivePayload` ensures corrupted live data blocks replacement.
- `TestChangePasswordRewrapsDEKWithoutRewritingPayload` and key-rotation tests cover successful operations, not crash points.

The baseline `go test ./...` and `go test -race ./...` both passed. These tests do not establish power-loss, storage-controller, APFS, or hardware-failure guarantees.

## Missing fault points

No test process currently terminates at each block/index/footer/seal write, sync, key-slot write/clear, migration, temp validation, atomic rename, parent-directory sync, or temp cleanup boundary. Disk-full, partial-write, permission, and `fsync` errors are not injected systematically. No key-slot crash matrix checks accepted passwords before/after each sync.

## Required invariant and planned harness

For each injected process-termination point, reopening must yield either the last confirmed state or a completely validated new state; it must never silently lose acknowledged data. Build subprocess tests with deterministic named fault points that are test-only or injected through narrow filesystem operations. Verify source hashes, tags, old/new password behavior, temp cleanup, and post-reopen continued writes. Document that process termination is not equivalent to power loss or physical media failure.
