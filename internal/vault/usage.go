package vault

import (
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
)

// StorageUsage is a snapshot of logical container bytes. AllocatedBytes is a
// separate filesystem measurement and may be unavailable on some platforms.
// UnknownBytes is never treated as reclaimable.
type StorageUsage struct {
	LogicalBytes                int64
	AllocatedBytes              int64
	AllocatedBytesAvailable     bool
	HeaderBytes                 int64
	ActivePlaintextBytes        int64
	ActiveEncryptedBlockBytes   int64
	CurrentMetadataBytes        int64
	HistoricalMetadataBytes     int64
	UnusedBlockBytes            int64
	UncommittedTailBytes        int64
	UnknownBytes                int64
	ReclaimableBytes            int64
	Fragmentation               float64
	EstimatedCompactedBytes     int64
	RequiredFreeBytes           int64
	ActiveFileCount             int
	TotalTransactions           uint64
	TransactionsAfterCheckpoint uint64
	AccountingComplete          bool
	UnknownReason               string
}

func ReclaimedStorageBytes(before, after StorageUsage) (int64, bool) {
	if before.AllocatedBytesAvailable && after.AllocatedBytesAvailable {
		if before.AllocatedBytes <= after.AllocatedBytes {
			return 0, true
		}
		return before.AllocatedBytes - after.AllocatedBytes, true
	}
	if before.LogicalBytes <= after.LogicalBytes {
		return 0, false
	}
	return before.LogicalBytes - after.LogicalBytes, false
}

type usageRange struct {
	offset int64
	size   int64
}

type usageSpan struct {
	start int64
	end   int64
}

var errIncompleteStorageAccounting = errors.New("container contains unknown storage ranges")

const compactionFreeSpaceReserve int64 = 1 << 20

// StorageUsage computes PVLT0003 byte accounting from authenticated index
// metadata. It reads index records and small framing fields, but never reads
// file payload ciphertext. Full payload integrity remains the responsibility
// of Verify.
func (Service) StorageUsage(path, password string) (StorageUsage, error) {
	var usage StorageUsage
	file, err := os.Open(path)
	if err != nil {
		return usage, err
	}
	defer file.Close()
	initial, err := file.Stat()
	if err != nil {
		return usage, err
	}
	usage.LogicalBytes = initial.Size()
	usage.AllocatedBytes, usage.AllocatedBytesAvailable = allocatedFileBytes(initial)
	if !initial.Mode().IsRegular() || initial.Size() < 8 {
		return unknownStorageUsage(usage, errors.New("container is not a supported regular file"))
	}
	var magic [8]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil {
		return unknownStorageUsage(usage, err)
	}
	if string(magic[:]) == streamMagic {
		header, aead, entries, tags, err := readStreamIndexFile(file, password)
		if err != nil {
			return unknownStorageUsage(usage, err)
		}
		return storageUsagePVLT0002(path, file, initial, usage, header, aead, entries, tags, streamV3WrappedSize)
	}
	if string(magic[:]) != streamV3Magic {
		return unknownStorageUsage(usage, errors.New("container format is not supported for storage accounting"))
	}

	header, aead, entries, tags, latest, err := readStreamV3IndexFile(file, password)
	if err != nil {
		return unknownStorageUsage(usage, err)
	}
	targetHeaderSize := int64(len(header))
	if !isWrappedStreamV3Header(header) {
		targetHeaderSize = streamV3WrappedSize
	}
	return storageUsagePVLT0003(path, file, initial, usage, header, aead, entries, tags, latest, targetHeaderSize)
}

func storageUsagePVLT0003(path string, file *os.File, initial os.FileInfo, usage StorageUsage, header []byte, aead cipher.AEAD, entries []Entry, tags []Tag, latest streamV3Commit, compactHeaderSize int64) (StorageUsage, error) {
	headerSize := int64(len(header))
	var err error
	usage.HeaderBytes = headerSize
	active := make(map[usageRange]struct{}, len(entries))
	activeBytes := int64(0)
	for _, entry := range entries {
		if entry.Size < 0 {
			return unknownStorageUsage(usage, fmt.Errorf("invalid active item size for %q", entry.Name))
		}
		var ok bool
		usage.ActivePlaintextBytes, ok = addUsageBytes(usage.ActivePlaintextBytes, entry.Size)
		if !ok {
			return unknownStorageUsage(usage, errors.New("active plaintext size overflows accounting"))
		}
		recordBytes := encodedRecordSize(entry.Size)
		if recordBytes < 0 {
			return unknownStorageUsage(usage, fmt.Errorf("invalid encrypted record size for %q", entry.Name))
		}
		if recordBytes == 0 {
			continue
		}
		key := usageRange{offset: entry.Offset, size: recordBytes}
		if _, duplicate := active[key]; duplicate {
			continue
		}
		active[key] = struct{}{}
		activeBytes, ok = addUsageBytes(activeBytes, recordBytes)
		if !ok {
			return unknownStorageUsage(usage, errors.New("active encrypted size overflows accounting"))
		}
	}
	usage.ActiveFileCount = len(entries)
	usage.ActiveEncryptedBlockBytes = activeBytes

	fileSize := initial.Size()
	committedEnd := latest.FooterOffset + latest.FooterSize
	if committedEnd < 0 || committedEnd > fileSize {
		return unknownStorageUsage(usage, errors.New("invalid committed container boundary"))
	}
	usage.UncommittedTailBytes = fileSize - committedEnd
	usage.TotalTransactions = latest.Sequence
	usage.CurrentMetadataBytes = latest.IndexLength + latest.FooterSize
	pendingActive := make(map[usageRange]struct{}, len(active))
	for key := range active {
		pendingActive[key] = struct{}{}
	}

	var unknownCommittedBytes int64
	var historicalMetadataBytes int64
	var unusedBlockBytes int64
	var accountedTransactions uint64
	var ok bool
	checkpointFound := false
	footerOffset := latest.FooterOffset
	for {
		commit, _, _, manifest, ok := readStreamV3CommitWithManifestAt(file, fileSize, footerOffset, header, aead, headerSize)
		if !ok {
			return unknownStorageUsage(usage, fmt.Errorf("cannot authenticate PVLT0003 history at footer %d", footerOffset))
		}
		accountedTransactions++
		if accountedTransactions == 1 {
			usage.CurrentMetadataBytes = commit.IndexLength + commit.FooterSize
		} else {
			var addOK bool
			historicalMetadataBytes, addOK = addUsageBytes(historicalMetadataBytes, commit.IndexLength+commit.FooterSize)
			if !addOK {
				return unknownStorageUsage(usage, errors.New("historical metadata size overflows accounting"))
			}
		}
		if !checkpointFound {
			if manifest.IndexMode == "" || manifest.IndexMode == "snapshot" {
				checkpointFound = true
			} else {
				usage.TransactionsAfterCheckpoint++
			}
		}

		dataStart := headerSize
		if commit.Sequence > 1 {
			dataStart, err = streamV3CommitEndAt(file, fileSize, commit.PreviousOffset)
			if err != nil {
				return unknownStorageUsage(usage, err)
			}
			if commit.PreviousOffset >= commit.FooterOffset {
				return unknownStorageUsage(usage, errors.New("invalid PVLT0003 commit order"))
			}
		}
		if dataStart > commit.IndexOffset {
			return unknownStorageUsage(usage, errors.New("overlapping PVLT0003 transaction ranges"))
		}

		newEntries := manifest.Entries
		if manifest.IndexMode == "delta" {
			newEntries = manifest.Upserts
		}
		if err := validateStreamEntriesFrom(newEntries, commit.IndexOffset, headerSize); err != nil {
			return unknownStorageUsage(usage, fmt.Errorf("invalid historical index entries: %w", err))
		}
		spans := make([]usageSpan, 0, len(newEntries))
		for _, entry := range newEntries {
			recordBytes := encodedRecordSize(entry.Size)
			if recordBytes < 0 {
				return unknownStorageUsage(usage, fmt.Errorf("invalid historical record size for %q", entry.Name))
			}
			if recordBytes == 0 {
				continue
			}
			end, ok := addUsageBytes(entry.Offset, recordBytes)
			if !ok {
				return unknownStorageUsage(usage, fmt.Errorf("historical record range overflows for %q", entry.Name))
			}
			if entry.Offset < dataStart {
				if end > dataStart {
					return unknownStorageUsage(usage, fmt.Errorf("record %q overlaps a committed transaction boundary", entry.Name))
				}
				continue
			}
			if entry.Offset >= commit.IndexOffset || end > commit.IndexOffset {
				return unknownStorageUsage(usage, fmt.Errorf("record %q overlaps current metadata", entry.Name))
			}
			spans = append(spans, usageSpan{start: entry.Offset, end: end})
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
		cursor := dataStart
		for _, span := range spans {
			if span.start < cursor {
				return unknownStorageUsage(usage, errors.New("overlapping historical encrypted record ranges"))
			}
			if span.start > cursor {
				unknownCommittedBytes, ok = addUsageBytes(unknownCommittedBytes, span.start-cursor)
				if !ok {
					return unknownStorageUsage(usage, errors.New("unknown byte size overflows accounting"))
				}
			}
			size := span.end - span.start
			key := usageRange{offset: span.start, size: size}
			if _, isActive := pendingActive[key]; isActive {
				delete(pendingActive, key)
			} else {
				unusedBlockBytes, ok = addUsageBytes(unusedBlockBytes, size)
				if !ok {
					return unknownStorageUsage(usage, errors.New("unused block size overflows accounting"))
				}
			}
			cursor = span.end
		}
		if cursor < commit.IndexOffset {
			unknownCommittedBytes, ok = addUsageBytes(unknownCommittedBytes, commit.IndexOffset-cursor)
			if !ok {
				return unknownStorageUsage(usage, errors.New("unknown byte size overflows accounting"))
			}
		}

		if commit.Sequence == 1 {
			if commit.PreviousOffset != 0 || accountedTransactions != latest.Sequence {
				return unknownStorageUsage(usage, errors.New("PVLT0003 commit history is incomplete"))
			}
			break
		}
		footerOffset = commit.PreviousOffset
	}
	if len(pendingActive) != 0 {
		return unknownStorageUsage(usage, errors.New("active item references bytes outside committed data records"))
	}
	usage.HistoricalMetadataBytes = historicalMetadataBytes
	usage.UnusedBlockBytes = unusedBlockBytes
	usage.UnknownBytes = unknownCommittedBytes
	usage.AccountingComplete = unknownCommittedBytes == 0
	if !usage.AccountingComplete {
		usage.UnknownReason = "committed transaction data contains unclassified byte ranges"
	}

	usage.ReclaimableBytes, ok = addUsageBytes(unusedBlockBytes, historicalMetadataBytes)
	if !ok {
		return unknownStorageUsage(usage, errors.New("reclaimable byte size overflows accounting"))
	}
	usage.ReclaimableBytes, ok = addUsageBytes(usage.ReclaimableBytes, usage.UncommittedTailBytes)
	if !ok {
		return unknownStorageUsage(usage, errors.New("reclaimable byte size overflows accounting"))
	}
	usage.EstimatedCompactedBytes, err = estimateCompactedStreamV3Size(compactHeaderSize, aead, entries, tags)
	if err != nil {
		return unknownStorageUsage(usage, err)
	}
	usage.RequiredFreeBytes, ok = addUsageBytes(usage.EstimatedCompactedBytes, compactionFreeSpaceReserve)
	if !ok {
		return unknownStorageUsage(usage, errors.New("required compaction free space overflows accounting"))
	}
	if usage.LogicalBytes > 0 {
		usage.Fragmentation = float64(usage.ReclaimableBytes) / float64(usage.LogicalBytes)
	}

	accounted := headerSize
	for _, value := range []int64{
		activeBytes,
		unusedBlockBytes,
		unknownCommittedBytes,
		usage.CurrentMetadataBytes,
		historicalMetadataBytes,
		usage.UncommittedTailBytes,
	} {
		accounted, ok = addUsageBytes(accounted, value)
		if !ok {
			return unknownStorageUsage(usage, errors.New("storage accounting overflows"))
		}
	}
	if accounted != usage.LogicalBytes {
		return unknownStorageUsage(usage, fmt.Errorf("storage byte partition mismatch: accounted %d of %d bytes", accounted, usage.LogicalBytes))
	}
	if err := ensureStorageSnapshotUnchanged(path, file, initial); err != nil {
		return unknownStorageUsage(usage, err)
	}
	if !usage.AccountingComplete {
		return usage, errIncompleteStorageAccounting
	}
	return usage, nil
}

// StorageUsage computes current PVLT0003 usage through an already-open session
// key. It never retains or requests the user's password and is intended for
// in-session background maintenance.
func (session *Session) StorageUsage() (StorageUsage, error) {
	path, header, aead, err := session.compactionKeySnapshot()
	if err != nil {
		return StorageUsage{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return StorageUsage{}, err
	}
	defer file.Close()
	initial, err := file.Stat()
	if err != nil {
		return StorageUsage{}, err
	}
	var usage StorageUsage
	usage.LogicalBytes = initial.Size()
	usage.AllocatedBytes, usage.AllocatedBytesAvailable = allocatedFileBytes(initial)
	var magic [8]byte
	if _, err := file.ReadAt(magic[:], 0); err != nil {
		return unknownStorageUsage(usage, err)
	}
	if string(magic[:]) == streamMagic {
		currentHeader, entries, tags, err := readStreamV2IndexWithSessionKey(file, header, aead)
		if err != nil {
			return unknownStorageUsage(usage, err)
		}
		return storageUsagePVLT0002(path, file, initial, usage, currentHeader, aead, entries, tags, streamHeaderSize)
	}
	currentHeader, currentAEAD, entries, tags, latest, err := readStreamV3IndexWithSessionKey(file, header, aead)
	if err != nil {
		return unknownStorageUsage(usage, err)
	}
	return storageUsagePVLT0003(path, file, initial, usage, currentHeader, currentAEAD, entries, tags, latest, int64(len(currentHeader)))
}

func storageUsagePVLT0002(path string, file *os.File, initial os.FileInfo, usage StorageUsage, header []byte, aead cipher.AEAD, entries []Entry, tags []Tag, compactHeaderSize int64) (StorageUsage, error) {
	var err error
	if len(header) != streamHeaderSize {
		return unknownStorageUsage(usage, errors.New("invalid PVLT0002 header size"))
	}
	var trailer [streamTrailerSize]byte
	if _, err := file.ReadAt(trailer[:], initial.Size()-streamTrailerSize); err != nil {
		return unknownStorageUsage(usage, err)
	}
	if string(trailer[:8]) != streamIndexMagic {
		return unknownStorageUsage(usage, errors.New("PVLT0002 index trailer is damaged"))
	}
	indexOffset := int64(binary.BigEndian.Uint64(trailer[8:16]))
	indexLength := int64(binary.BigEndian.Uint64(trailer[16:24]))
	indexEnd, ok := addUsageBytes(indexOffset, indexLength)
	if !ok || indexOffset < streamHeaderSize || indexLength < 0 {
		return unknownStorageUsage(usage, errors.New("invalid PVLT0002 index bounds"))
	}
	fileEnd, ok := addUsageBytes(indexEnd, streamTrailerSize)
	if !ok || fileEnd != initial.Size() {
		return unknownStorageUsage(usage, errors.New("invalid PVLT0002 index bounds"))
	}
	usage.HeaderBytes = streamHeaderSize
	usage.ActiveFileCount = len(entries)
	usage.TotalTransactions = 1
	usage.CurrentMetadataBytes = indexLength + streamTrailerSize
	spans := make([]usageSpan, 0, len(entries))
	for _, entry := range entries {
		var ok bool
		usage.ActivePlaintextBytes, ok = addUsageBytes(usage.ActivePlaintextBytes, entry.Size)
		if !ok {
			return unknownStorageUsage(usage, errors.New("active plaintext size overflows accounting"))
		}
		recordBytes := encodedRecordSize(entry.Size)
		if recordBytes < 0 {
			return unknownStorageUsage(usage, fmt.Errorf("invalid encrypted record size for %q", entry.Name))
		}
		if recordBytes > 0 {
			end, ok := addUsageBytes(entry.Offset, recordBytes)
			if !ok {
				return unknownStorageUsage(usage, fmt.Errorf("PVLT0002 record range overflows for %q", entry.Name))
			}
			spans = append(spans, usageSpan{start: entry.Offset, end: end})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	cursor := int64(streamHeaderSize)
	for _, span := range spans {
		if span.start < cursor || span.end > indexOffset {
			return unknownStorageUsage(usage, errors.New("invalid or overlapping PVLT0002 item ranges"))
		}
		if span.start > cursor {
			usage.UnknownBytes, ok = addUsageBytes(usage.UnknownBytes, span.start-cursor)
			if !ok {
				return unknownStorageUsage(usage, errors.New("PVLT0002 unknown byte size overflows accounting"))
			}
		}
		var ok bool
		usage.ActiveEncryptedBlockBytes, ok = addUsageBytes(usage.ActiveEncryptedBlockBytes, span.end-span.start)
		if !ok {
			return unknownStorageUsage(usage, errors.New("active encrypted size overflows accounting"))
		}
		cursor = span.end
	}
	if cursor < indexOffset {
		usage.UnknownBytes, ok = addUsageBytes(usage.UnknownBytes, indexOffset-cursor)
		if !ok {
			return unknownStorageUsage(usage, errors.New("PVLT0002 unknown byte size overflows accounting"))
		}
	}
	usage.AccountingComplete = usage.UnknownBytes == 0
	if !usage.AccountingComplete {
		usage.UnknownReason = "PVLT0002 data region contains unclassified byte ranges"
	}
	usage.EstimatedCompactedBytes, err = estimateCompactedStreamV3Size(compactHeaderSize, aead, entries, tags)
	if err != nil {
		return unknownStorageUsage(usage, err)
	}
	usage.RequiredFreeBytes, ok = addUsageBytes(usage.EstimatedCompactedBytes, compactionFreeSpaceReserve)
	if !ok {
		return unknownStorageUsage(usage, errors.New("required compaction free space overflows accounting"))
	}
	accounted := usage.HeaderBytes + usage.ActiveEncryptedBlockBytes + usage.UnknownBytes + usage.CurrentMetadataBytes
	if accounted != usage.LogicalBytes {
		return unknownStorageUsage(usage, fmt.Errorf("PVLT0002 storage byte partition mismatch: accounted %d of %d bytes", accounted, usage.LogicalBytes))
	}
	if err := ensureStorageSnapshotUnchanged(path, file, initial); err != nil {
		return unknownStorageUsage(usage, err)
	}
	if !usage.AccountingComplete {
		return usage, errIncompleteStorageAccounting
	}
	return usage, nil
}

func unknownStorageUsage(usage StorageUsage, cause error) (StorageUsage, error) {
	usage.HeaderBytes = 0
	usage.ActivePlaintextBytes = 0
	usage.ActiveEncryptedBlockBytes = 0
	usage.CurrentMetadataBytes = 0
	usage.HistoricalMetadataBytes = 0
	usage.UnusedBlockBytes = 0
	usage.UncommittedTailBytes = 0
	usage.ReclaimableBytes = 0
	usage.Fragmentation = 0
	usage.EstimatedCompactedBytes = 0
	usage.RequiredFreeBytes = 0
	usage.ActiveFileCount = 0
	usage.TotalTransactions = 0
	usage.TransactionsAfterCheckpoint = 0
	usage.AccountingComplete = false
	usage.UnknownBytes = usage.LogicalBytes
	if cause != nil {
		usage.UnknownReason = cause.Error()
		return usage, cause
	}
	usage.UnknownReason = "storage accounting could not validate the container"
	return usage, errIncompleteStorageAccounting
}

func addUsageBytes(left, right int64) (int64, bool) {
	if left < 0 || right < 0 || left > int64(^uint64(0)>>1)-right {
		return left, false
	}
	return left + right, true
}

func streamV3CommitEndAt(file *os.File, fileSize, footerOffset int64) (int64, error) {
	if footerOffset < 0 || footerOffset > fileSize-streamV3FooterSize {
		return 0, errors.New("invalid previous PVLT0003 commit boundary")
	}
	var footer [streamV3FooterSize]byte
	if _, err := file.ReadAt(footer[:], footerOffset); err != nil {
		return 0, err
	}
	if string(footer[:8]) != streamV3CommitMagic {
		return 0, errors.New("previous PVLT0003 commit footer is missing")
	}
	end := footerOffset + streamV3FooterSize
	if end <= fileSize-streamV3CommitSealSize {
		var seal [streamV3CommitSealSize]byte
		if _, err := file.ReadAt(seal[:], end); err == nil && string(seal[:8]) == streamV3CommitSealMagic {
			if !validStreamV3CommitSeal(footer[:], seal[:]) {
				return 0, errors.New("previous PVLT0003 commit seal is damaged")
			}
			end += streamV3CommitSealSize
		}
	}
	return end, nil
}

func estimateCompactedStreamV3Size(headerSize int64, aead cipher.AEAD, entries []Entry, tags []Tag) (int64, error) {
	ordered := append([]Entry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })
	updated := make(map[string]Entry, len(ordered))
	position := headerSize
	blockBytes := int64(0)
	for _, entry := range ordered {
		entry.Offset = position
		recordBytes := encodedRecordSize(entry.Size)
		if recordBytes < 0 {
			return 0, fmt.Errorf("invalid record size for %q", entry.Name)
		}
		var ok bool
		position, ok = addUsageBytes(position, recordBytes)
		if !ok {
			return 0, errors.New("compacted item size overflows")
		}
		blockBytes, ok = addUsageBytes(blockBytes, recordBytes)
		if !ok {
			return 0, errors.New("compacted block size overflows")
		}
		updated[entry.Name] = entry
	}
	compactedEntries := make([]Entry, len(entries))
	for i, entry := range entries {
		compactedEntries[i] = updated[entry.Name]
	}
	manifest := streamV3Manifest{
		IntegrityMode: "records",
		Sequence:      1,
		IndexMode:     "snapshot",
		Entries:       compactedEntries,
		Tags:          makeTagCatalog(tags, tagsFromEntries(compactedEntries)),
	}
	plain, err := json.Marshal(manifest)
	if err != nil {
		return 0, err
	}
	if len(plain) > maxIndexSize {
		return 0, errors.New("compacted collection index exceeds the 16 MiB limit")
	}
	indexBytes := int64(nonceSize + len(plain) + aead.Overhead())
	size, ok := addUsageBytes(headerSize, blockBytes)
	if !ok {
		return 0, errors.New("compacted container size overflows")
	}
	size, ok = addUsageBytes(size, indexBytes+streamV3CommitRecordSize)
	if !ok {
		return 0, errors.New("compacted metadata size overflows")
	}
	return size, nil
}

func ensureStorageSnapshotUnchanged(path string, file *os.File, initial os.FileInfo) error {
	current, err := file.Stat()
	if err != nil {
		return err
	}
	pathInfo, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(initial, current) || !os.SameFile(current, pathInfo) || initial.Size() != current.Size() || !initial.ModTime().Equal(current.ModTime()) {
		return errors.New("container changed while storage usage was being measured")
	}
	return nil
}
