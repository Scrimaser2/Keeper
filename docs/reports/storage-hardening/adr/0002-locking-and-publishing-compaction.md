# ADR 0002: Keep full-duration collection lock during compaction

- Status: Accepted for the current implementation; revisit only with a proven generation protocol.
- Date: 2026-12-11.
- Scope: Safe manual compaction and automatic compaction when added.

## Context

Compaction creates a new file from a snapshot of the active index and later replaces the collection path. A writer that commits after snapshot capture must not have its changes overwritten by a stale candidate. The existing per-collection lock already serializes cooperating processes across write operations.

## Decision

Hold the exclusive collection lock from snapshot and accounting through candidate validation and atomic publication. Before rename, verify that the source still refers to the same file and has the same size and modification time. Write a sibling temporary file with restrictive permissions, copy live encrypted records in bounded chunks, authenticate every candidate payload, compare the index/tags, sync the candidate, then rename it over the source. Sync the containing directory on Unix and reopen/validate the published file. Cancellation stops before the publication boundary.

Do not introduce optimistic compaction or a short-lock publication protocol until tests prove it cannot lose changes, including cooperating process writers and lifecycle races.

## Alternatives considered

- Copy without a lock, then briefly lock and reconcile: rejected because the current append-log format does not provide a safe delta-merge protocol for a stale snapshot.
- Keep the old implementation without disk-space preflight or candidate verification: rejected because a failed candidate must not replace confirmed data and disk exhaustion should fail before work begins when measurable.
- Background compaction without operation state: deferred; scheduler lifecycle, cooldown, resource blockers, and UI progress must be designed separately.

## Consequences

- Cooperating writers wait for the full copy and verification interval. Production-sized lock duration is not measured yet.
- Preflight requires estimated candidate bytes plus a bounded 1 MiB reserve, and free space is rechecked while writing.
- Existing read sessions keep their old file handle/snapshot on tested local behavior. Windows and power-loss behavior remain unverified.
- Unix parent-directory sync is attempted. The current Windows implementation cannot provide portable directory fsync through the package's APIs and does not claim that guarantee.
- Ordinary pre-publication failures/cancellation preserve the source and remove the temporary candidate. Crash abandonment cleanup is not implemented.

## Evidence

Focused local tests: `TestCompactionCancellationAndByteProgress`, `TestCompactionFreeSpacePreflight`, `TestCompactionPreservesExistingReadSession`, `TestPVLT0003CompactionDropsDeletedPayload`, and `TestCompactionRejectsDamagedLivePayload`.

Reproduce with:

```sh
go test ./internal/vault -run '^(TestCompactionCancellationAndByteProgress|TestCompactionFreeSpacePreflight|TestCompactionPreservesExistingReadSession|TestPVLT0003CompactionDropsDeletedPayload|TestCompactionRejectsDamagedLivePayload)$' -count=1 -v
```

## Follow-up

Measure lock hold time and progress reporting under representative file counts and byte sizes. Add deterministic crash/fault points at candidate write, sync, validation, rename, and directory-sync boundaries. Until then, this ADR describes local process-level behavior, not hardware power-loss durability.
