# ADR 0003: Defer per-object cryptographic erasure

- Status: Accepted for the current PVLT0003 hardening scope
- Date: 2026-12-11

## Context

PVLT0003 protects payload records with a container DEK. Logical deletion removes an entry from the active index, while its encrypted record remains in the append-only file until compaction. Compaction writes a smaller current file but cannot guarantee removal of copies in backups, APFS snapshots, copy-on-write blocks, SSD wear-leveling areas, or an already-open reader. Password change only rewraps the same DEK. Full DEK rotation re-encrypts active entries into a new file and omits deleted records from that new file, but cannot erase external or historical copies.

Per-object or per-group keys could support cryptographic deletion by destroying the key for an object once no live references remain. PVLT0003 currently deduplicates identical content at import time and stores path metadata and tags in authenticated indexes. A correct key granularity must account for multiple names sharing one payload, future references, historical indexes, backups, open sessions retaining the DEK/context, and migration from the current single-DEK design.

## Decision

Do not add per-object keys or claim cryptographic erasure in this storage-hardening change. Preserve the current container-DEK format and append-only compatibility. Document logical deletion, physical space reclamation, and cryptographic erasure as separate properties. Keep compaction and DEK rotation descriptions explicit about snapshots, backups, copy-on-write filesystems, SSD media, and open sessions.

## Alternatives considered

1. **One key per file path.** Rejected because deduplicated payloads may be referenced by multiple paths, so deleting one path must not destroy data still referenced elsewhere. Path renames and historical indexes also complicate key lookup.
2. **One key per unique content object.** More compatible with deduplication, but old backups and snapshots still retain the wrapped object key unless the key catalog itself is safely destroyed everywhere. Object IDs and a versioned key catalog would require a format migration.
3. **Groups of objects per key.** Reduces key-management overhead but deletion only destroys groups, not individual objects, and group membership/history must be authenticated and versioned.
4. **Rewrite and zero the old file during compaction.** Rejected as a secure-erasure guarantee because filesystems, snapshots, SSD remapping, and backups may retain physical copies.

## Consequences

- Current compatibility and single-DEK code remain unchanged.
- Manual and automatic compaction may reclaim logical file space but must not be presented as secure deletion.
- A future object-key design needs a new format version, authenticated key-generation/catalog metadata, crash and rollback analysis, dedup/reference tests, migration semantics, backup behavior, and a distinct user-facing contract.
- Independent cryptographic review is still required before describing a future design as cryptographic erasure.
