# Crash consistency and fault injection

Status: **selected process-exit boundaries and cross-process lock exclusion PASS; OS I/O error injection, full competing-compaction stress, and power-loss claims remain NOT RUN**.

## Harness and boundaries covered

`internal/vault/fault_injection.go` contains a nil-by-default atomic hook. Production code has no environment variable or user setting that activates it; subprocess tests install a hook and exit at deterministic durability boundaries. The harness covers:

- Append: payload block, payload write, index write/sync, footer write/sync, and seal write/sync.
- Password rewrap: new slot write/sync and old slot clear/clear sync. Each point verifies old/new password acceptance according to whether the new slot was durably synced.
- Compaction and DEK rotation: candidate sync, before/after atomic rename, parent-directory sync, and compaction temp cleanup.
- PVLT0002 and direct-key PVLT0003 migration: candidate sync, before/after rename, and parent-directory sync.
- Reopen after child process termination, content/hash/tag checks, and continued writes for recovered containers.
- Reopen cleanup of abandoned operation candidates under the collection lock.
- A separate-process lock-holder test confirms that another process attempting session compaction receives `ErrCollectionBusy`; after release, compaction and full `Verify` succeed.

Reproduce the process-exit matrix with:

```sh
make crash-test
```

The final `make check` passed the full non-race suite. The full `go test -race -timeout=30m ./...` suite passed; the added cross-process lock test also passed a targeted race run. The local suite does not yet run two processes that both attempt full compaction work concurrently.

## Boundaries not covered

The hooks terminate a process; they do not inject short writes, disk-full errors during each write, read errors, `fsync`/directory-sync failures, rename permission failures, physical power loss, APFS journal recovery, controller cache loss, or failing media. Insufficient-space preflight and cancellation have separate tests, but these are not substitutes for OS-level error injection. The tests run on Darwin `x86_64` under `VirtualApple`, not on Intel hardware or Windows.

The invariant established by current tests is limited to the enumerated points: after process termination the reopened container is either the prior confirmed state or a validated new state, with the password behavior asserted at rewrap boundaries. Do not extrapolate this evidence to power-loss durability or hardware failure.
