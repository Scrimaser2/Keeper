# Storage accounting

Status: **implemented for PVLT0002 and PVLT0003; focused tests PASS**. Statistics authenticate the index/commit metadata and inspect framed ranges without scanning file payload ciphertext. Full payload verification remains a separate operation.

## Required partition of logical file bytes

For a valid committed PVLT0003 file, `Service.StorageUsage` accounts every byte in `[0, logical_file_size)` exactly once as one of:

- Header/key envelope.
- Unique live encrypted item records.
- Unused encrypted item records (historical, replaced, or tombstoned).
- Current encrypted index and current commit footer/seal.
- Historical encrypted indexes and commit footers/seals.
- Uncommitted tail after the last confirmed commit.
- Unknown or damaged range.

The implementation walks the authenticated commit chain, applies snapshot/delta metadata, and collects encoded record intervals. It uses unique `(offset,size)` ranges rather than summing path references, so a shared physical interval is counted once. Existing writes deduplicate identical content before appending; they do not create shared block references. Overlapping ranges or invalid history fail closed and report the entire container as unknown.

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
- `RequiredFreeBytes`: estimated candidate size plus a bounded 1 MiB reserve; must be checked against filesystem availability before starting. The compactor also checks remaining space while writing.
- `ActiveFileCount` and `TransactionsAfterCheckpoint`: derived from authenticated index/commit metadata.

No payload scan is required for routine stats. The design may traverse and authenticate historical index records, but must label that cost and may cache only with a correct generation invalidation rule. It must not infer that ciphertext is valid from offsets alone; a full integrity verification remains a separate operation.

## Allocation algorithm

Walk the authenticated commit chain and parse each bounded encrypted index record. Collect unique record intervals from snapshot entries and delta upserts. Record exact index/footer/seal intervals. Derive each committed transaction's data region from the prior committed end to its index start. Subtract the union of known item-record intervals; any residual segment is `UnknownBytes`, not silently assumed free. Bytes after the confirmed tip are an uncommitted tail. If history cannot be authenticated or parsed, report the full file as unknown and return an error. Compaction refuses incomplete accounting. PVLT0002 has no transaction history, so unclassified bytes in its data area remain unknown and block compaction rather than being assumed reclaimable.

For PVLT0003, `ReclaimableBytes` is unused committed records + historical metadata + uncommitted tail. It deliberately excludes unknown bytes and current metadata. `Fragmentation` is `ReclaimableBytes / LogicalBytes`, or zero for an empty file. `EstimatedCompactedBytes` uses the exact JSON encoding and new snapshot/checkpoint framing; the compactor verifies that the generated candidate has this exact size before publication. Filesystem allocated blocks use `st_blocks * 512` where available; Windows reports the measurement unavailable. `ActivePlaintextBytes` is a per-path sum and can count equal-content files separately.

## Required tests

Focused local coverage passes for active/deleted payloads, replacement, duplicate import, metadata-only commits, checkpoints, corrupted commit history, uncommitted tail, PVLT0002 compatibility, exact post-compaction size, and the full byte partition. `BenchmarkStorageUsageFiles` also completed on a 100,000-file/entry container under a 500 MiB Go memory limit. Mass-deletion stress, an actually shared physical range, corrupt-large-history workloads, and Windows allocated-size reporting remain untested.

Reproduce the focused suite with:

```sh
go test ./internal/vault -run '^(TestStorageUsage.*|TestPVLT0003DeltaIndexesAndCheckpoints)$' -count=1 -v
```
