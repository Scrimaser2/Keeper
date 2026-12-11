# Acceptance matrix

Status: **active; critical requirements remain open**.

| Requirement | Phase 0 status | Evidence / next gate |
|---|---|---|
| Separate branch/worktree from latest main | PASS | Branch `codex/storage-hardening-automatic-compaction`, base `dead7ba`, attached worktree. |
| Confirm physical-space issue | PASS | `TestPVLT0003DeleteRetainsPayloadUntilCompaction`; byte sizes in baseline report. |
| Exact storage accounting and unknown ranges | NOT RUN | Phase 1 implementation and partition/invariant tests. |
| Manual compaction safely reclaims dead blocks | PARTIAL | Existing compactor/test pass for one fixture; free-space, directory-sync, crash evidence missing. |
| Automatic policy/scheduler/settings/retries | NOT RUN | Phase 3 implementation/tests. |
| Concurrent access and no stale publication | PARTIAL | Existing lock/process/session tests pass; cancellation and stale-generation scenarios missing. |
| Crash/fault injection guarantees | NOT RUN | Phase 4 harness and matrix. |
| Index/replay performance improvement | NOT RUN | Baseline benchmark inadequate; Phase 5 measurements required. |
| Crypto, key-slot, plaintext-temp audit | PARTIAL | Initial threat model only; Phase 6 focused audit/tests required. |
| GUI operation state and storage controls | NOT RUN | Phase 7 plus real app inspection. |
| Backward compatibility | PARTIAL | Existing suite passes; full version/operation compatibility matrix missing. |
| `go test ./...`, `go test -race ./...`, `go vet ./...` baseline | PASS | `benchmark-baseline.md`. |
| `make fuzz`, `make security`, `make crash-test`, `make load-test` | NOT RUN | Commands do not all exist yet. |
| Local app build and browser/app verification | NOT RUN | Phase 8. |
| Production-ready claim | NOT CLAIMED | Critical checks remain incomplete. |
