# Final report — Keeper storage hardening

Status: **IN PROGRESS — Phases 0–2 implemented; Phases 3–8 remain open**.

## Confirmed problem

PVLT0003 deletion appends a tombstone/index transaction but leaves the deleted ciphertext in the append-only file. A deterministic local test measured growth from 1,704,461 to 1,704,761 bytes on delete and shrinkage to 338 bytes after empty-container compaction.

## Completed so far

- Created the requested isolated branch/worktree from fetched `origin/main` at `dead7ba7ae7dae31e628d83fe0dda418ec009425`; the primary checkout remained on `main`.
- Inspected recent history, storage/service/index code, existing tests, README/PVLT0003 docs, compaction path, locks, UI security form, and media plaintext lifecycle.
- Added the reproducible deletion/compaction audit test.
- Captured local test/race/vet and existing microbenchmark baselines.
- Created this report set, initial threat model, design contract, and acceptance matrix.
- Added `Service.StorageUsage` for PVLT0002/PVLT0003 with unique physical-range accounting, explicit unknown/damaged bytes, metadata history, uncommitted tails, filesystem allocation reporting where available, and exact candidate-size estimation.
- Hardened manual compaction with free-space preflight plus 1 MiB reserve, bounded copy, cancellation/progress, payload verification, source-generation recheck, atomic publication, Unix parent-directory sync, and post-publication validation.
- Added focused accounting, cancellation, insufficient-space, damaged-payload, deletion-reclamation, and open-reader snapshot tests. The changed full suite passed before the last reserve/bounds guard; focused tests and `go vet ./...` passed after that guard.
- Added initial open-index and 1,000-file accounting microbenchmarks. Their measurements do not establish an improvement or justify policy thresholds.

## Not yet completed

Automatic compaction scheduler/settings, fault injection, systematic cross-process compaction and crash guarantees, index replay optimization, focused crypto/key-slot remediation, UI integration and real-app verification, complete local validation targets, and final compatibility matrix remain NOT RUN or partial. Windows directory fsync is unavailable in the current implementation; APFS allocation and power-loss guarantees are unverified. No production-readiness or broad security guarantee is claimed.

## Remaining risks and recommended next phase

Proceed with a bounded automatic scheduler that calls the storage-layer compactor only after eligibility checks, then implement crash/fault coverage and performance/security/UI work. Preserve PVLT0003 compatibility. Do not enable automatic compaction on incomplete/damaged accounting. Keep the existing full-duration blocking lock until an optimistic protocol has a proven no-lost-update contract. Follow the acceptance matrix and update this report only from actual local evidence.

Detailed evidence: [`architecture-audit.md`](architecture-audit.md), [`threat-model.md`](threat-model.md), [`storage-accounting.md`](storage-accounting.md), [`crash-consistency.md`](crash-consistency.md), [`benchmark-baseline.md`](benchmark-baseline.md), [`benchmark-results.md`](benchmark-results.md), [`ui-verification.md`](ui-verification.md), [`acceptance-matrix.md`](acceptance-matrix.md).
