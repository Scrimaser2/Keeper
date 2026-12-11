# Storage accounting

Status: **not implemented at Phase 0**. The report defines the accounting contract to use during Phase 1.

## Required partition of logical file bytes

For a valid committed PVLT0003 file, account every byte in `[0, logical_file_size)` exactly once as one of:

- Header/key envelope.
- Unique live encrypted item records.
- Unused encrypted item records (historical, replaced, or tombstoned).
- Current encrypted index and current commit footer/seal.
- Historical encrypted indexes and commit footers/seals.
- Uncommitted tail after the last confirmed commit.
- Unknown or damaged range.

Use interval sets, not summation over path references. Reject overlapping live ranges as corruption or classify the affected range as unknown; never count a shared range twice. Current writers skip duplicate content by hash instead of creating shared references, but the accounting model must still deduplicate identical physical intervals.

## Statistics and precision

- `LogicalBytes`: exact `stat.Size()`.
- `AllocatedBytes`: filesystem-reported allocation where supported; carry an availability flag. Do not equate this with logical size.
- `ActivePlaintextBytes`: exact sum of active entry sizes (per path; not deduplicated by content hash).
- `ActiveEncryptedRecordBytes`: unique encoded record ranges referenced by the latest index.
- `CurrentMetadataBytes`: latest encrypted index plus footer/seal.
- `HistoricalMetadataBytes`: prior committed index and footer/seal ranges.
- `UnusedBlockBytes`: committed data-record ranges not referenced by the latest index.
- `UncommittedTailBytes`: bytes after the last fully confirmed commit.
- `UnknownBytes`: all remaining or malformed ranges; expose completeness and error reason.
- `ReclaimableBytes`: only ranges a successful compaction is expected to omit; exclude unknown/damaged bytes.
- `Fragmentation`: define as reclaimable committed bytes divided by logical file bytes, with empty/small-container handling documented.
- `EstimatedCompactedBytes`: header + unique live records + one current checkpoint/commit; exact for a successfully verified candidate, estimate before then.
- `RequiredFreeBytes`: candidate size plus bounded safety overhead; must be checked against filesystem availability before starting.
- `ActiveFileCount` and `TransactionsAfterCheckpoint`: derived from authenticated index/commit metadata.

No payload scan is required for routine stats. The design may traverse and authenticate historical index records, but must label that cost and may cache only with a correct generation invalidation rule. It must not infer that ciphertext is valid from offsets alone; a full integrity verification remains a separate operation.

## Allocation algorithm

Walk the authenticated commit chain and parse each bounded encrypted index record. Collect unique record intervals from snapshot entries and delta upserts. Record exact index/footer intervals. Derive each committed transaction's data region from the prior committed end to its index start. Subtract the union of known item-record intervals; any residual or malformed segment is `UnknownBytes`, not silently assumed free. Bytes after the confirmed tip are uncommitted tail. If history cannot be authenticated or parsed, mark the affected accounting incomplete and do not auto-compact based on a fabricated reclaimable total.

## Required tests

Cover single/mass delete, replacement, duplicate import, tags, metadata-only commits, checkpoints, common intervals, corrupt history, incomplete tail, allocated-size unavailable, empty live set, and equality of the accounting partition to `stat.Size()`.
