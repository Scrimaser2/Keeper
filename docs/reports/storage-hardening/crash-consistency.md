# Crash consistency and fault injection

Status: **selected process-exit boundaries, injected compaction error boundaries, short-write handling, and bounded competing-compaction stress PASS; actual device errors and power-loss behavior remain NOT RUN**.

## Harness and boundaries covered

`internal/vault/fault_injection.go` contains a nil-by-default atomic hook. Production code has no environment variable or user setting that activates it; subprocess tests install a hook and exit at deterministic durability boundaries. The harness covers:

- Append: payload block, payload write, index write/sync, footer write/sync, and seal write/sync.
- Password rewrap: new slot write/sync and old slot clear/clear sync. Each point verifies old/new password acceptance according to whether the new slot was durably synced.
- Compaction and DEK rotation: candidate sync, before/after atomic rename, parent-directory sync, and compaction temp cleanup.
- PVLT0002 and direct-key PVLT0003 migration: candidate sync, before/after rename, and parent-directory sync.
- Reopen after child process termination, content/hash/tag checks, and continued writes for recovered containers.
- Reopen cleanup of abandoned operation candidates under the collection lock.
- A separate-process lock-holder test confirms that another process attempting session compaction receives `ErrCollectionBusy`; after release, compaction and full `Verify` succeed.
- `TestCompetingCompactionsAcrossProcesses` runs three child processes through four session-based compaction rounds each, then verifies the resulting container and surviving payload. `TestCompactionSerializesConcurrentDeletionAtPublication` confirms a deletion queued during publication commits afterward and survives.
- `TestCopyEncryptedRecordRejectsShortWrite` checks that the copy helper returns `io.ErrShortWrite`. `TestCompactionFilesystemFailureBoundaries` injects errors before payload copy, candidate sync, and rename, plus after rename at the directory-sync boundary. It checks cleanup, source preservation before publication, and a valid published container afterward. These are package-level injected errors at durability boundaries; they do not cause the operating system's write, `fsync`, rename, or directory-sync calls themselves to fail.

Reproduce the process-exit matrix with:

```sh
make crash-test
```

The final `make check` passed the full non-race suite. The full `go test -race -timeout=30m ./...` suite passed; focused ordinary and race runs also passed for the new publication-order, process-stress, and injected-error tests.

## Boundaries not covered

The process-exit hooks and package-level error hooks do not emulate actual OS short writes, disk-full errors during each write, read errors, `fsync`/directory-sync syscall failures, rename permission failures, physical power loss, APFS journal recovery, controller cache loss, or failing media. Insufficient-space preflight, a short-writing test writer, and injected boundary errors cover parts of those paths, but do not substitute for OS-level fault injection. The tests run on Darwin `x86_64` under `VirtualApple`, not on Intel hardware or Windows.

The invariant established by current tests is limited to the enumerated points: after process termination the reopened container is either the prior confirmed state or a validated new state, with the password behavior asserted at rewrap boundaries. Do not extrapolate this evidence to power-loss durability or hardware failure.
