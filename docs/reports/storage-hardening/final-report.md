# Final report — Keeper storage hardening

Status: **implementation and available local validation complete under the current user scope. Functional native UI and further container-size testing were skipped by user instruction; no production-ready claim.** Updated 2026-12-15.

## Confirmed problem

PVLT0003 deletion appends a tombstone/index transaction but leaves deleted ciphertext in the append-only file. A deterministic local test measured growth from 1,704,461 bytes to 1,704,761 after delete, then shrinkage to 338 bytes after empty-container compaction.

## Implemented

- Added exact PVLT0002/PVLT0003 storage accounting, candidate-size estimation, damage/unknown-byte reporting, and byte partition checks.
- Hardened manual compaction with free-space preflight and reserve, bounded copying, cancellation until publication, progress reporting, candidate payload verification, source-generation validation, atomic rename, Unix directory sync, reopen validation, and stale operation-file cleanup.
- Added per-session automatic compaction with conservative defaults, debounce, cooldown, lock/resource blockers, bounded retry, I/O limiting, progress/cancel/status, and per-container preferences.
- Moved long-running create, restore, and security operations off the UI thread; added operation identity and repeated-action guards. Added storage controls and removed the synthetic terminal/operations panel and bundled data.
- Optimized PVLT0003 delta replay to apply authenticated changes to a single map and sort once. The checkpoint interval remains fixed at 32 commits.
- Hardened plaintext viewer temp directories and lifecycle with private permissions, unique/exclusive files, ownership/age/symlink checks, startup cleanup, and a per-session lease inherited by the viewer where supported.
- Added selected process-exit crash/fault tests plus injected copy/sync/rename/directory-sync failure boundaries, local Make targets for checks/fuzz/bench/crash/load, a test-space guard, security-pattern scan, threat model, design/audit reports, and ADRs including the decision to defer per-object cryptographic erasure.

## Local verification completed

- After adding the injected compaction I/O failure tests, `make check` passed with the full non-race suite; `internal/vault` took 145.558 s. `make fuzz`, `make bench`, `make crash-test`, and `make load-test` also passed with bounded local settings.
- The latest `make race` passed all packages with `TEST_TIMEOUT=30m`; `internal/vault` took 1,201.604 s. An earlier attempt hit Go's default 10-minute timeout during the existing PBKDF2-heavy `TestPVLT0003DefersItemCorruptionDetectionUntilRead`; the Makefile now configures a 30-minute default for test and race targets.
- The cross-process lock-holder test passed focused ordinary and race runs, verifying that compaction defers while another process owns the collection lock.
- A follow-up concurrency test holds compaction at the atomic publication boundary, confirms a second compaction is rejected, and confirms a concurrent deletion commits afterward without losing the surviving payload. Its focused ordinary run passed in 8.438 s and focused race run passed in 33.500 s; the subsequent complete `make check` also passed with this test included.
- Latest `make build` after the I/O hardening produced a universal `arm64` + `x86_64` macOS app; strict ad-hoc code-signature verification and `lipo -archs` passed.
- Windows cross-compilation of the storage and media packages passed. The full Fyne application did not cross-compile in this environment because `go-gl/gl` excludes all files for the Windows target; no Windows runtime behavior was tested.
- Reproducible compaction benchmarks passed at 1 GiB and 10 GiB with three samples each. Median throughput was 57.88 MiB/s and 76.49 MiB/s respectively; all six runs passed post-compaction `Verify`. An additional 10 GiB run passed with `GOMEMLIMIT=500MiB`. Constrained `StorageUsage` workloads passed at 10,000 and 100,000 files under the 500 MiB Go memory limit.
- A follow-up 1 GiB compaction benchmark passed three more samples under `GOMEMLIMIT=500MiB`, with median throughput 66.62 MiB/s; each result passed `Verify`. Its task-specific cache and test data were removed.
- The real app launched. The storage panel rendered and the removed synthetic panel was absent. The native file chooser stopped accepting pointer input through CUA, so a real container could not be loaded. The user instructed to skip the functional UI stage; no UI compaction flow is claimed as verified.
- Delta-chain open benchmark samples were about 54% below a single baseline sample, but this comparison is suggestive only. It includes PBKDF2 and is not statistically conclusive. No large-scale compaction benchmark was run.

## Remaining verification and limitations

Functional UI scenarios and 100 GiB compaction remain unverified after the user chose to skip the UI stage and requested no further container-size tests. The 100 GiB case needs about 300.25 GiB plus headroom; its preflight required 314,834,944 KiB and found 17,298,384 KiB available before stopping. A post-cleanup `df -h` check showed 16 GiB free. Other unverified evidence includes actual disk-full device behavior, process RSS/device I/O and lock-wait distributions, exhaustive operation combinations, Windows runtime, Intel Mac runtime, power-loss behavior, and independent cryptographic review. Injected copy/sync/rename/directory-sync boundary errors passed; this does not simulate a physical device filling during a write. Windows durability was not tested. No adaptive checkpoints, tail locator, Argon2id migration, rollback protection, secure erase guarantee, or per-object key erasure were added. Compaction reclaims current-file space but cannot erase old copies in backups, APFS snapshots, copy-on-write blocks, or SSD wear-leveling areas.

The requested implementation is available on the isolated worktree branch `codex/storage-hardening-automatic-compaction`; the primary checkout remains untouched. The user explicitly skipped functional UI verification and all further container-size tests. No CI/CD, push, merge, or release was performed. This closes the authorized implementation scope without asserting the waived verification as passed or claiming production readiness.

## Implementation commits

- `06d0d71` — storage engine, scheduler, crash recovery, security, and benchmark harness.
- `4926574` — storage UI, asynchronous operation guards, and removal of the fake operations panel.
- `92a939a` — local validation workflows.
- `cce79e6752ba0c2147c6c89431ca622618f54cd3` — refreshed and verified Universal app bundle; implementation head SHA before this report-only commit.
- `f4ccd08` — compaction copy/sync/rename/directory-sync error hooks and short-write tests; focused ordinary/race tests plus full `make check` and `make race` passed.
- `fb4c0fc` — Universal app rebuilt from the updated storage code; strict signature and architecture checks passed.

## Follow-up verification commit

- `e8f2d6e507e932e086d845786674b0b54097ef4b` — publication/write-order concurrency test. Focused ordinary run, focused race run, and the complete `make check` passed with it included.
- `23f2c61bd7e2afd1f25278ea02f7017bdc12b1d0` — three processes × four compactions; focused ordinary run passed in 7.897 s and focused race run in 25.637 s, followed by passing full `make check` and `make race` runs.
- `c9f3647c8884573abf7587586c93b20d174da160` — configurable 30-minute timeout for local test and race targets.

## Verification target fix

- `TEST_TIMEOUT` is configurable and defaults to `30m` for `make test` and `make race`, so the full race suite does not rely on Go's shorter default. `make -n race` confirmed the target passes this timeout to `go test`.

No remote operation was performed.

Detailed evidence: [`architecture-audit.md`](architecture-audit.md), [`threat-model.md`](threat-model.md), [`storage-accounting.md`](storage-accounting.md), [`crash-consistency.md`](crash-consistency.md), [`benchmark-baseline.md`](benchmark-baseline.md), [`benchmark-results.md`](benchmark-results.md), [`ui-verification.md`](ui-verification.md), [`acceptance-matrix.md`](acceptance-matrix.md).
