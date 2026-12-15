# ADR 0003: Defer per-object cryptographic erasure

- Status: Deferred; PVLT0003 continues to use one DEK per container.
- Date: 2026-12-15.
- Scope: Distinguish logical deletion, physical space reclamation, and cryptographic erasure; record the requirements for a future format design.

## Context

PVLT0003 encrypts payloads with a container DEK. Deletion appends a tombstone; compaction later omits unreachable records from the current container file. This can reduce the file's logical and allocated size, but does not establish secure erasure: old bytes may remain in backups, APFS snapshots, copy-on-write blocks, SSD wear-leveling areas, or an already-open reader's file handle.

DEK rotation rewrites active records under a new DEK and atomically publishes the new container. It does not erase older copies of the file or old DEKs retained by backups, snapshots, or open sessions. Password rewrap changes how the existing DEK is protected; it does not re-encrypt payloads. Neither operation is represented as guaranteed cryptographic erasure.

Per-object or per-group keys could make deletion revoke less data than rotating the entire container DEK. The design must account for shared records, deduplication, multiple live references, historical indexes, concurrent sessions, and backup copies. If key material needed to decrypt an object remains in an old index, backup, or snapshot, deleting the current reference alone does not erase that object cryptographically.

## Decision

Do not add per-object or per-group keys to PVLT0003 in this change. Preserve the existing format and container-level DEK. Keep compaction as physical space reclamation and keep DEK rotation as re-encryption of active content into a new container. Document their limits and do not claim secure erase or cryptographic deletion.

A future object-key design requires a versioned format proposal, migration and compatibility contract, threat analysis, and independent tests before implementation. This ADR does not authorize an incompatible change.

## Alternatives considered

- **One key per object, wrapped in the current encrypted index:** deferred because old index records and backups can retain the wrapped key; removing a path reference would not revoke every historical copy.
- **One key per deduplicated record or group:** deferred because the key can be revoked only after the last live reference is gone, requiring authenticated reference accounting and careful recovery across historical commits.
- **External key store with revocation:** deferred because it adds availability, backup, rollback, access-control, and recovery dependencies outside the current self-contained container contract.
- **Rotate the container DEK after every deletion:** rejected as a deletion guarantee; it rewrites all active records, has substantial I/O cost, and still cannot erase old copies or open-session keys.

## Requirements for a future proposal

- Authenticate object identifiers, key wrapping metadata, generations, and reference state.
- Define behavior for duplicate content, shared records, path copies, history, and the last live reference.
- Define whether historical indexes retain object keys and how compaction and backups affect revocation.
- Specify open-session behavior, concurrent reads, crash recovery, password rewrap, container DEK rotation, and migration from PVLT0002/PVLT0003.
- Define rollback limits without a trusted external monotonic state source.
- Measure storage, CPU, and write-amplification costs and test crash boundaries before rollout.

## Consequences

Logical deletion removes an entry from the current index. Compaction may reclaim space in the current file. Neither guarantees physical overwrite or cryptographic erasure. A future design must be evaluated against backups, snapshots, copy-on-write storage, SSD behavior, and live key copies in process memory; this ADR makes no guarantee about those media or copies.
