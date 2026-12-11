# Acceptance matrix

Status: **active; critical requirements remain open**.

| Requirement | Phase 0 status | Evidence / next gate |
|---|---|---|
| Separate branch/worktree from latest main | PASS | Branch `codex/storage-hardening-automatic-compaction`, base `dead7ba`, attached worktree. |
| Confirm physical-space issue | PASS | `TestPVLT0003DeleteRetainsPayloadUntilCompaction`; byte sizes in baseline report. |
| Exact storage accounting and unknown ranges | PASS (focused fixtures) | `Service.StorageUsage`; V2/V3 byte partition; delete/replacement/dedup/metadata/checkpoint/tail/corrupt-history tests. Large-scale/common-range fixtures remain NOT RUN. |
| Manual compaction safely reclaims dead blocks | PASS (focused local tests; platform limits) | `CompactWithOptions` preflight, 1 MiB reserve, bounded copy, cancellation, candidate payload verification, generation check, atomic rename, Unix directory sync; session/corrupt-payload tests pass. Crash injection and production-sized lock duration remain NOT RUN. |
| Automatic policy/scheduler/settings/retries | NOT RUN | Phase 3 implementation/tests. |
| Concurrent access and no stale publication | PARTIAL | Existing lock/process/session tests and compaction snapshot test pass; systematic two-process compaction, stale-generation fault injection, and write-wait duration remain NOT RUN. |
| Crash/fault injection guarantees | NOT RUN | Phase 4 harness and matrix. |
| Index/replay performance improvement | NOT RUN | Baseline benchmark inadequate; Phase 5 measurements required. |
| Crypto, key-slot, plaintext-temp audit | PARTIAL | Initial threat model only; Phase 6 focused audit/tests required. |
| GUI operation state and storage controls | NOT RUN | Phase 7 plus real app inspection. |
| Backward compatibility | PARTIAL | Existing suite passes; full version/operation compatibility matrix missing. |
| Baseline `go test ./...`, `go test -race ./...`, `go vet ./...` | PASS | `benchmark-baseline.md`. |
| Changed `go test ./...` | PASS (before final reserve/bounds guard) | Full suite passed after accounting and compaction implementation; latest 1 MiB reserve/overflow guard has focused tests PASS, and final full suite remains a Phase 8 gate. |
| Changed `go vet ./...` | PASS | Run after the final reserve and PVLT0002 bounds changes. |
| `make fuzz`, `make security`, `make crash-test`, `make load-test` | NOT RUN | Commands do not all exist yet. |
| Local app build and browser/app verification | NOT RUN | Phase 8. |
| Production-ready claim | NOT CLAIMED | Critical checks remain incomplete. |
