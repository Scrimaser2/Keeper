# ADR 0001: Preserve the PVLT0003 append log

Status: **accepted for the current work; no container-format change approved by this ADR**.

## Context

PVLT0003 commits append encrypted item records and authenticated index transactions. Deletion appends a tombstone, and old payloads remain until compaction. Existing containers must stay readable. Replacing the engine or changing record/key-slot formats would add migration and crash risk.

## Decision

Keep the append-only storage engine and current PVLT0003 wire format while implementing metadata-based accounting and safe compaction. Use the existing cross-process exclusive lock for publication until an optimistic protocol is proven. Any format-level tail locator, key-slot authentication change, or object-key scheme requires its own ADR, compatibility analysis, and tests.

## Alternatives considered

- Replace storage with a database: rejected because the goal explicitly preserves the append log and a storage-engine replacement is unnecessary.
- Rewrite the container on each delete: rejected because it defeats append-only write behavior and increases write amplification.
- Add a new on-disk locator immediately: deferred because the current EOF footer can be probed without changing format; fallback scanning remains for incomplete tails.
- Introduce per-object keys for cryptographic deletion: deferred to a separate format/migration decision; current compaction is not secure erase.

## Consequences

- Accounting must traverse authenticated historical index metadata to identify old blocks; it must never read every payload for routine stats.
- Compaction remains the physical-space reclamation mechanism.
- Historical ciphertext remains in backups/snapshots and cannot be advertised as securely erased.
- Existing container compatibility remains a hard gate for each stage.
