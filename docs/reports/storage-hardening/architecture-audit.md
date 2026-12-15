# Architecture audit — Keeper storage hardening

Status: **baseline audit completed; subsequent code-path changes and remaining evidence are summarized below**.

## Baseline and scope

- Repository: `Scrimaser2/Keeper` (`photovault` Go module).
- Base: `origin/main`, `dead7ba7ae7dae31e628d83fe0dda418ec009425`.
- Audit date: 2026-12-11.
- Worktree: `/Users/redcollar/.codex/worktrees/storage-hardening/Keeper`.
- Branch: `codex/storage-hardening-automatic-compaction`.
- Main checkout remained on `main`; no push, merge, CI, or cloud pipeline was created.
- History inspected included append-only storage, PVLT0003 wrapping, authenticated commits, deltas/checkpoints, and DEK rotation.

## Confirmed baseline findings

1. **Delete did not physically shrink PVLT0003.** `Service.Delete` appended a tombstone/index transaction. `TestPVLT0003DeleteRetainsPayloadUntilCompaction` reproduced 1,704,461 bytes before delete, 1,704,761 after, and 338 bytes after empty compaction for a deterministic 1,572,864-byte payload.
2. **Replacement and metadata edits append.** A replacement makes its former record unreachable until compaction; metadata/tag edits append index history without copying payloads.
3. **Content deduplication skips duplicate imports; it does not add a second path reference to a shared physical record.** Accounting still uses unique physical ranges and fails closed on overlap/unknown regions.
4. **Existing checkpoints are full snapshots every 32 commits.** Prior to this work, replay rebuilt/sorted intermediate entry lists and performed unnecessary JSON marshal/unmarshal work. The replay now applies the authenticated chain to a single working map and sorts only the final result; full range validation still runs per commit. The interval remains fixed and no tail locator was added.
5. **Explicit compaction already existed but lacked exact accounting preflight, cancellation/progress, source-generation validation, parent-directory sync, and robust abandoned-temp cleanup.** These have been added. The full-duration exclusive lock remains by design; production-sized lock time is unmeasured.
6. **Cross-process writer locking existed.** Automatic compaction now uses a nonblocking lock attempt; deterministic tests verify deferral while the lock is held. `TestCompetingCompactionsAcrossProcesses` also completes four compaction rounds in each of three processes against one container, followed by verification and payload comparison. A separate publication-boundary test confirms a queued deletion commits after compaction without being lost.
7. **Automatic policy/scheduling was absent.** A bounded per-session worker, configurable policy, debounce/cooldown, critical-operation blockers, bounded retries, I/O limiting, and per-container UI preferences have been added.
8. **Security-tab operations previously allowed repeated untracked starts.** The current security form guards concurrent starts, tracks an operation ID and selected path, runs work off the UI thread, and ignores stale completions. Restore and create run asynchronously. Operation compatibility is still primarily enforced by per-container locks and compaction blockers, not a fully centralized operation registry.
9. **Viewer plaintext lacked startup cleanup and active-instance lease coordination.** Preview files now use private, unique directories, exclusive file creation, owner/age/prefix/symlink checks, startup cleanup, and a lease inherited by the native viewer where supported. Full physical erasure is not claimed.
10. **PVLT0003 key-slot generation is outside the current slot AAD.** The generation can affect slot selection and permit denial of service; it cannot forge a slot. In-place remediation would break compatibility, so the limitation is documented. Password-change generation overflow now fails closed.

## Initial measurements and baseline verification

Baseline `go test ./...`, `go test -race ./...`, and `go vet ./...` passed. The baseline 8 MiB stream read was 530,332,291 ns/op, 5,523,936 B sampled heap delta, 25,187,368 B/op, and 250,170 allocations/op on Darwin 25.3.0, Go 1.25.0, `darwin/amd64`, `VirtualApple @ 2.50GHz`. This is not Intel Mac evidence. See `benchmark-baseline.md` for methodology and limits.

## Resolved and open items

- Resolved: unique-range byte accounting; exact logical/estimated candidate stats; disk preflight; verified bounded atomic compaction; automatic scheduling; selected process-exit fault matrix; map-based delta replay; plaintext temp cleanup and leases; UI controls and local validation targets.
- Open: adaptive checkpoints and tail locator; 100,000-entry index-replay measurements (the separate 100,000-file storage-accounting workload passed); 100 GiB compaction, peak RSS, device-level I/O/write amplification, and production-sized lock-duration metrics; actual device-full, syscall-level I/O failures, and power-loss behavior; Windows runtime/allocated-byte testing; Intel Mac runtime; independent crypto audit; and functional real-app scenarios. Bounded competing-compaction stress, short-write handling, and injected errors at compaction copy/sync/rename/publication boundaries passed. Repeated 1/10 GiB compaction and 10,000/100,000-file storage-accounting measurements passed; see `benchmark-results.md` and `crash-consistency.md`.

The audit does not claim production readiness. Detailed results and reproduction commands are in the phase reports and acceptance matrix.
