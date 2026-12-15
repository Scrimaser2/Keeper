package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const testPassword = "vault-test-password"

func createTestVault(t testing.TB, data []byte) (string, string) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	container := filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "file.bin"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: container, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(container, archiveName), filepath.Join(root, "restore")
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	want := bytes.Repeat([]byte("photo-vault-round-trip\x00"), 8192)
	collection, destination := createTestVault(t, want)
	if err := (Service{}).Restore(RestoreOptions{Collection: collection, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(destination, "file.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("restored bytes do not match source")
	}
}

func TestEncryptedBlockCorruptionIsRejected(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("x"), streamChunkSize+3))
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := session.Items()[0]
	_ = session.Close()
	file, err := os.OpenFile(collection, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	position := entry.Offset + 4 + nonceSize + 1
	if _, err := file.ReadAt(b[:], position); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x80
	if _, err := file.WriteAt(b[:], position); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Verify(collection, testPassword); err == nil {
		t.Fatal("full integrity verification accepted corrupted ciphertext")
	}
}

func TestTruncatedSnapshotReturnsUnexpectedEOF(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("truncate"), 2048))
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	entry := session.Items()[0]
	reader, err := session.Open(entry.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := os.Truncate(collection, entry.Offset+2); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, reader); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected unexpected EOF after truncation, got %v", err)
	}
}

func TestTruncatedSnapshotAtChunkBoundaryReturnsUnexpectedEOF(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("b"), 2*streamChunkSize))
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	entry := session.Items()[0]
	reader, err := session.Open(entry.Name)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := os.Truncate(collection, entry.Offset+encodedRecordSize(streamChunkSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, reader); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected unexpected EOF at encrypted block boundary, got %v", err)
	}
}

func TestSessionKeepsSnapshotAcrossWrite(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("second-file"), 1024)
	if err := os.WriteFile(filepath.Join(source, "a.bin"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "b.bin"), want, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := (Service{}).Delete(collection, testPassword, "a.bin"); err != nil {
		t.Fatal(err)
	}
	newSession, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer newSession.Close()
	var oldOffset, newOffset int64
	for _, item := range session.Items() {
		if item.Name == "b.bin" {
			oldOffset = item.Offset
		}
	}
	for _, item := range newSession.Items() {
		if item.Name == "b.bin" {
			newOffset = item.Offset
		}
	}
	if oldOffset != newOffset {
		t.Fatalf("append-only deletion unexpectedly moved live data: old=%d new=%d", oldOffset, newOffset)
	}
	reader, err := session.Open("b.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("session did not retain its original snapshot")
	}
}

func TestRestoreFailurePreservesExistingFile(t *testing.T) {
	collection, destination := createTestVault(t, bytes.Repeat([]byte("secret"), 1024))
	if err := os.MkdirAll(destination, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(destination, "file.bin")
	if err := os.WriteFile(target, []byte("keep-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := session.Items()[0]
	_ = session.Close()
	file, err := os.OpenFile(collection, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	position := entry.Offset + 4 + nonceSize + 1
	if _, err := file.ReadAt(b[:], position); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 1
	if _, err := file.WriteAt(b[:], position); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if err := (Service{}).Restore(RestoreOptions{Collection: collection, Destination: destination, Key: testPassword}); err == nil {
		t.Fatal("restore unexpectedly succeeded")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep-existing" {
		t.Fatalf("existing file was changed: %q", got)
	}
}

func TestConcurrentWriterProcessHelper(t *testing.T) {
	path := os.Getenv("PHOTOVAULT_TEST_WRITER_PATH")
	if path == "" {
		return
	}
	if _, err := (Service{}).AddTag(path, testPassword, os.Getenv("PHOTOVAULT_TEST_WRITER_TAG"), []string{"file.bin"}); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentWritesFromProcesses(t *testing.T) {
	collection, _ := createTestVault(t, []byte("content"))
	children := make([]*exec.Cmd, 2)
	for i, tag := range []string{"process-one", "process-two"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentWriterProcessHelper$")
		cmd.Env = append(os.Environ(), "PHOTOVAULT_TEST_WRITER_PATH="+collection, "PHOTOVAULT_TEST_WRITER_TAG="+tag)
		children[i] = cmd
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range children {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("writer process failed: %v", err)
		}
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	var names []string
	for _, tag := range session.Tags() {
		names = append(names, tag.Name)
	}
	for _, want := range []string{"process-one", "process-two"} {
		found := false
		for _, name := range names {
			if name == want {
				found = true
			}
		}
		if !found {
			t.Errorf("tag %q was lost to concurrent write", want)
		}
	}
}

func TestMigrationV1ToV2(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.vault")
	want := []byte("legacy photo")
	data, err := encode(map[string][]byte{"old.jpg": want}, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := session.Open("old.jpg")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	_ = reader.Close()
	_ = session.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("migrated item contents differ")
	}
	current, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var magic [8]byte
	_, _ = io.ReadFull(current, magic[:])
	_ = current.Close()
	if string(magic[:]) != streamMagic {
		t.Fatalf("expected v2 magic, got %q", magic)
	}
	if _, err := os.Stat(path + ".legacy"); err != nil {
		t.Fatalf("legacy backup missing: %v", err)
	}
}

func TestPVLT0003AppendRecoversCommittedSnapshot(t *testing.T) {
	collection, _ := createTestVault(t, []byte("keep-me"))
	file, err := os.OpenFile(collection, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, first, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("incomplete-transaction-tail")); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	_ = session.Close()
	if _, err := (Service{}).CreateTag(collection, testPassword, "recovered"); err != nil {
		t.Fatal(err)
	}
	file, err = os.Open(collection)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	_, _, _, tags, second, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if second.Sequence != first.Sequence+1 || second.PreviousOffset != first.FooterOffset {
		t.Fatalf("commit chain did not advance correctly: first=%+v second=%+v", first, second)
	}
	if _, ok := findTagByName(tags, "recovered"); !ok {
		t.Fatal("new committed metadata was not recovered")
	}
}

func TestPVLT0003CompactionDropsDeletedPayload(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	keep := bytes.Repeat([]byte("live"), 1024)
	dead := bytes.Repeat([]byte("deleted"), 1024)
	if err := os.WriteFile(filepath.Join(source, "a-dead.bin"), dead, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "b-live.bin"), keep, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	if err := (Service{}).Delete(collection, testPassword, "a-dead.bin"); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Compact(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() >= before.Size() {
		t.Fatalf("compaction did not reclaim space: before=%d after=%d", before.Size(), after.Size())
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got := len(session.Items()); got != 1 {
		t.Fatalf("expected one live file after compaction, got %d", got)
	}
	reader, err := session.Open("b-live.bin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, keep) {
		t.Fatal("compaction changed live file contents")
	}
}

func TestCompactionCancellationAndByteProgress(t *testing.T) {
	content := bytes.Repeat([]byte("compaction-progress-check\x00"), (6<<20)/26)
	collection, _ := createTestVault(t, content)
	original, err := os.ReadFile(collection)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var cancelledAt CompactionProgress
	err = (Service{}).CompactWithOptions(collection, testPassword, CompactionOptions{
		Context: ctx,
		Progress: func(progress CompactionProgress) {
			if progress.Stage == CompactionStageCopying && progress.ProcessedBytes > 0 {
				cancelledAt = progress
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before publication, got %v", err)
	}
	if cancelledAt.ProcessedBytes <= 0 || !cancelledAt.Cancellable {
		t.Fatalf("cancellation progress did not report copied bytes: %+v", cancelledAt)
	}
	afterCancel, err := os.ReadFile(collection)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, afterCancel) {
		t.Fatal("cancellation changed the source container")
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(collection), ".vault-v3-compact-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("cancellation left temporary compaction files: %v", leftovers)
	}

	var stages []CompactionProgress
	if err := (Service{}).CompactWithOptions(collection, testPassword, CompactionOptions{
		Progress: func(progress CompactionProgress) { stages = append(stages, progress) },
	}); err != nil {
		t.Fatal(err)
	}
	var sawCopy, sawVerify, sawPublishing, sawCompleted bool
	for _, progress := range stages {
		switch progress.Stage {
		case CompactionStageCopying:
			sawCopy = sawCopy || (progress.ProcessedBytes > 0 && progress.TotalBytes > 0 && progress.ProcessedBytes <= progress.TotalBytes && progress.Cancellable)
		case CompactionStageVerifying:
			sawVerify = sawVerify || (progress.ProcessedBytes > 0 && progress.TotalBytes == int64(len(content)) && progress.Cancellable)
		case CompactionStagePublishing:
			sawPublishing = !progress.Cancellable
		case CompactionStageCompleted:
			sawCompleted = !progress.Cancellable
		}
	}
	if !sawCopy || !sawVerify || !sawPublishing || !sawCompleted {
		t.Fatalf("compaction progress did not cover byte-based cancellable and publication stages: %+v", stages)
	}
}

func TestCompactionFreeSpacePreflight(t *testing.T) {
	if err := requireFreeSpace(101, 100); !errors.Is(err, ErrInsufficientSpace) {
		t.Fatalf("expected insufficient-space error, got %v", err)
	}
	if err := requireFreeSpace(100, 100); err != nil {
		t.Fatalf("exactly sufficient free space was rejected: %v", err)
	}
}

func TestCompactionPreservesExistingReadSession(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("reader-snapshot-during-compaction\x00"), 2048)
	if err := os.WriteFile(filepath.Join(source, "keep.bin"), want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "remove.bin"), []byte("tombstone"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	reader, err := session.Open("keep.bin")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := (Service{}).Delete(collection, testPassword, "remove.bin"); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Compact(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("existing read session lost its original snapshot during compaction")
	}
}

func TestCompactSessionUsesLatestCommittedGeneration(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("latest-generation-after-open\x00"), 2048)
	if err := os.WriteFile(filepath.Join(source, "keep.bin"), want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "remove.bin"), []byte("tombstone"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := (Service{}).Delete(collection, testPassword, "remove.bin"); err != nil {
		t.Fatal(err)
	}
	usage, err := session.StorageUsage()
	if err != nil {
		t.Fatal(err)
	}
	if usage.ActiveFileCount != 1 || usage.ReclaimableBytes == 0 {
		t.Fatalf("session key did not observe the latest committed accounting: %+v", usage)
	}
	if err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{}); err != nil {
		t.Fatal(err)
	}
	opened, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	items := opened.Items()
	if len(items) != 1 || items[0].Name != "keep.bin" {
		t.Fatalf("session compaction lost or resurrected entries: %+v", items)
	}
	reader, err := opened.Open("keep.bin")
	if err != nil {
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("session compaction changed the latest live payload")
	}
}

func TestCompactSessionRejectsRotatedDEK(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("rotation-generation-check\x00"), 1024))
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := (Service{}).RotateDataKey(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{}); err == nil {
		t.Fatal("stale session key unexpectedly compacted a collection after DEK rotation")
	}
	opened, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	if len(opened.Items()) != 1 {
		t.Fatal("rejecting stale session compaction damaged the rotated collection")
	}
}

func TestPVLT0003DeleteRetainsPayloadUntilCompaction(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("append-only-reclaim-check\x00"), 64<<10))
	initial, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	deleted, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Size() <= initial.Size() {
		t.Fatalf("logical deletion unexpectedly reclaimed the append-only payload: initial=%d after-delete=%d", initial.Size(), deleted.Size())
	}
	if err := (Service{}).Compact(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	compacted, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("container bytes: initial=%d after-delete=%d after-compaction=%d", initial.Size(), deleted.Size(), compacted.Size())
	if compacted.Size() >= deleted.Size() {
		t.Fatalf("compaction did not reclaim deleted payload bytes: after-delete=%d after-compaction=%d", deleted.Size(), compacted.Size())
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got := len(session.Items()); got != 0 {
		t.Fatalf("expected an empty collection after compaction, got %d items", got)
	}
}

func TestStorageUsageAccountsDeletedAndActiveRecords(t *testing.T) {
	content := bytes.Repeat([]byte("accounting-check\x00"), 4096)
	collection, _ := createTestVault(t, content)
	service := Service{}
	before, err := service.StorageUsage(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, before)
	if !before.AccountingComplete || before.ActiveFileCount != 1 || before.ActivePlaintextBytes != int64(len(content)) {
		t.Fatalf("unexpected active-file statistics: %+v", before)
	}
	if before.ActiveEncryptedBlockBytes != encodedRecordSize(int64(len(content))) || before.UnusedBlockBytes != 0 {
		t.Fatalf("active block accounting is incorrect: %+v", before)
	}
	if before.EstimatedCompactedBytes != before.LogicalBytes {
		t.Fatalf("compact single-checkpoint container estimate differs: estimated=%d actual=%d", before.EstimatedCompactedBytes, before.LogicalBytes)
	}

	if err := service.Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	deleted, err := service.StorageUsage(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, deleted)
	if deleted.ActiveFileCount != 0 || deleted.ActivePlaintextBytes != 0 || deleted.ActiveEncryptedBlockBytes != 0 {
		t.Fatalf("deleted data remains active in accounting: %+v", deleted)
	}
	if deleted.UnusedBlockBytes != encodedRecordSize(int64(len(content))) || deleted.HistoricalMetadataBytes == 0 {
		t.Fatalf("deleted payload or historical index was not accounted: %+v", deleted)
	}
	if deleted.TransactionsAfterCheckpoint != 1 || deleted.ReclaimableBytes < deleted.UnusedBlockBytes {
		t.Fatalf("delete accounting missed transaction/reclaimable bytes: %+v", deleted)
	}

	if err := service.Compact(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	compacted, err := service.StorageUsage(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, compacted)
	if compacted.LogicalBytes != deleted.EstimatedCompactedBytes || compacted.UnusedBlockBytes != 0 || compacted.HistoricalMetadataBytes != 0 || compacted.ReclaimableBytes != 0 {
		t.Fatalf("post-compaction statistics do not match the candidate estimate: compacted=%+v before=%+v", compacted, deleted)
	}
}

func TestStorageUsageReplacementAndDeduplication(t *testing.T) {
	root := t.TempDir()
	firstSource := filepath.Join(root, "first")
	destination := filepath.Join(root, "container")
	secondSource := filepath.Join(root, "second")
	for _, directory := range []string{firstSource, secondSource} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	oldContent := bytes.Repeat([]byte("old-version"), 2048)
	newContent := bytes.Repeat([]byte("new-version"), 1024)
	if err := os.WriteFile(filepath.Join(firstSource, "file.bin"), oldContent, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: firstSource, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secondSource, "file.bin"), newContent, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: secondSource, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	duplicateSource := filepath.Join(root, "duplicates")
	if err := os.Mkdir(duplicateSource, 0700); err != nil {
		t.Fatal(err)
	}
	duplicateContent := bytes.Repeat([]byte("one-physical-copy"), 512)
	for _, name := range []string{"duplicate-a.bin", "duplicate-b.bin"} {
		if err := os.WriteFile(filepath.Join(duplicateSource, name), duplicateContent, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := (Service{}).Create(CreateOptions{Source: duplicateSource, Destination: destination, Key: testPassword})
	if err != nil {
		t.Fatal(err)
	}
	if result.DuplicateFiles != 1 {
		t.Fatalf("expected one duplicate input to be skipped, got %d", result.DuplicateFiles)
	}
	usage, err := (Service{}).StorageUsage(filepath.Join(destination, archiveName), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, usage)
	wantPlaintext := int64(len(newContent) + len(duplicateContent))
	wantBlocks := encodedRecordSize(int64(len(newContent))) + encodedRecordSize(int64(len(duplicateContent)))
	if usage.ActiveFileCount != 2 || usage.ActivePlaintextBytes != wantPlaintext || usage.ActiveEncryptedBlockBytes != wantBlocks {
		t.Fatalf("replacement or duplicate accounting is incorrect: %+v", usage)
	}
	if usage.UnusedBlockBytes != encodedRecordSize(int64(len(oldContent))) {
		t.Fatalf("replaced payload was not counted once as unused: got=%d want=%d", usage.UnusedBlockBytes, encodedRecordSize(int64(len(oldContent))))
	}
}

func TestStorageUsageCountsMetadataAndUncommittedTail(t *testing.T) {
	collection, _ := createTestVault(t, []byte("metadata-only transaction"))
	if _, err := (Service{}).CreateTag(collection, testPassword, "blue"); err != nil {
		t.Fatal(err)
	}
	tail := []byte("incomplete-usage-tail")
	file, err := os.OpenFile(collection, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(tail); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	usage, err := (Service{}).StorageUsage(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, usage)
	if usage.TotalTransactions != 2 || usage.TransactionsAfterCheckpoint != 1 || usage.HistoricalMetadataBytes == 0 {
		t.Fatalf("historical commit metadata was not counted: %+v", usage)
	}
	if usage.UncommittedTailBytes != int64(len(tail)) || usage.UnknownBytes != 0 || !usage.AccountingComplete {
		t.Fatalf("uncommitted tail was not classified precisely: %+v", usage)
	}
}

func TestStorageUsageDamagedContainerIsUnknown(t *testing.T) {
	collection, _ := createTestVault(t, []byte("integrity boundary"))
	info, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(collection, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	var last [1]byte
	if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	last[0] ^= 0xff
	if _, err := file.WriteAt(last[:], info.Size()-1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	usage, err := (Service{}).StorageUsage(collection, testPassword)
	if err == nil {
		t.Fatal("expected damaged container to fail storage accounting")
	}
	if usage.AccountingComplete || usage.UnknownBytes != info.Size() || usage.ReclaimableBytes != 0 {
		t.Fatalf("damaged container was given fabricated accounting: %+v", usage)
	}
	assertStorageUsagePartition(t, usage)
}

func TestStorageUsagePVLT0002Compatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-stream.vault")
	content := bytes.Repeat([]byte("pvlt0002-compatible"), 1024)
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "legacy.bin", Size: int64(len(content)), Hash: hashString(content)}
	if err := writeInitialStream(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{entry.Name: bytes.NewReader(content)}); err != nil {
		t.Fatal(err)
	}
	usage, err := (Service{}).StorageUsage(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, usage)
	if !usage.AccountingComplete || usage.ActiveFileCount != 1 || usage.ActivePlaintextBytes != int64(len(content)) || usage.ReclaimableBytes != 0 {
		t.Fatalf("PVLT0002 usage was not reported compatibly: %+v", usage)
	}
	if err := (Service{}).Compact(path, testPassword); err != nil {
		t.Fatal(err)
	}
	compacted, err := (Service{}).StorageUsage(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if compacted.LogicalBytes != usage.EstimatedCompactedBytes {
		t.Fatalf("PVLT0002 compaction estimate differs from PVLT0003 result: estimated=%d actual=%d", usage.EstimatedCompactedBytes, compacted.LogicalBytes)
	}
}

func TestCompactSessionConvertsPVLT0002WithOpenKeyContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-session.vault")
	content := bytes.Repeat([]byte("pvlt0002-session-compaction"), 512)
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "legacy.bin", Size: int64(len(content)), Hash: hashString(content)}
	if err := writeInitialStream(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{entry.Name: bytes.NewReader(content)}); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{}); err != nil {
		t.Fatal(err)
	}
	usage, err := session.StorageUsage()
	if err != nil {
		t.Fatalf("open PVLT0002 session key could not observe the converted PVLT0003 container: %v", err)
	}
	assertStorageUsagePartition(t, usage)
	if !usage.AccountingComplete || usage.ActiveFileCount != 1 {
		t.Fatalf("converted usage is incomplete: %+v", usage)
	}
	opened, err := (Service{}).OpenSession(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	reader, err := opened.Open(entry.Name)
	if err != nil {
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("PVLT0002 session compaction changed the payload")
	}
}

func assertStorageUsagePartition(t *testing.T, usage StorageUsage) {
	t.Helper()
	parts := []int64{
		usage.HeaderBytes,
		usage.ActiveEncryptedBlockBytes,
		usage.UnusedBlockBytes,
		usage.UnknownBytes,
		usage.CurrentMetadataBytes,
		usage.HistoricalMetadataBytes,
		usage.UncommittedTailBytes,
	}
	var total int64
	for _, part := range parts {
		var ok bool
		total, ok = addUsageBytes(total, part)
		if !ok {
			t.Fatal("storage partition overflowed")
		}
	}
	if total != usage.LogicalBytes {
		t.Fatalf("storage partition accounts for %d of %d logical bytes: %+v", total, usage.LogicalBytes, usage)
	}
}

func TestPVLT0002UpgradesOnFirstMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.vault")
	data := []byte("old data")
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "old.bin", Size: int64(len(data)), Hash: hashString(data)}
	if err := writeInitialStream(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{"old.bin": bytes.NewReader(data)}); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Delete(path, testPassword, "old.bin"); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var magic [8]byte
	_, _ = io.ReadFull(file, magic[:])
	_ = file.Close()
	if string(magic[:]) != streamV3Magic {
		t.Fatalf("expected first mutation to upgrade to PVLT0003, got %q", magic)
	}
}

func TestChangePasswordRewrapsDEKWithoutRewritingPayload(t *testing.T) {
	want := bytes.Repeat([]byte("password rotation keeps payload"), 1024)
	collection, _ := createTestVault(t, want)
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	before, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "rotated-password"
	if err := (Service{}).ChangePassword(collection, testPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(collection)
	if err != nil {
		t.Fatal(err)
	}
	if before.Size() != after.Size() {
		t.Fatalf("password change altered container size: before=%d after=%d", before.Size(), after.Size())
	}
	if _, err := (Service{}).OpenSession(collection, testPassword); err == nil {
		t.Fatal("old password still opens the collection")
	}
	updated, err := (Service{}).OpenSession(collection, newPassword)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := updated.Open("file.bin")
	if err != nil {
		_ = updated.Close()
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	_ = reader.Close()
	_ = updated.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("password change modified encrypted payload")
	}
	oldReader, err := session.Open("file.bin")
	if err != nil {
		t.Fatal(err)
	}
	oldData, err := io.ReadAll(oldReader)
	_ = oldReader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldData, want) {
		t.Fatal("existing snapshot stopped working after password change")
	}
}

func TestRotateDataKeyReencryptsPayloads(t *testing.T) {
	want := bytes.Repeat([]byte("fresh DEK"), 4096)
	collection, _ := createTestVault(t, want)
	before, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := before.Items()[0]
	_ = before.Close()
	oldFile, err := os.Open(collection)
	if err != nil {
		t.Fatal(err)
	}
	oldCiphertext := make([]byte, encodedRecordSize(entry.Size))
	if _, err := oldFile.ReadAt(oldCiphertext, entry.Offset); err != nil {
		_ = oldFile.Close()
		t.Fatal(err)
	}
	_ = oldFile.Close()
	if err := (Service{}).RotateDataKey(collection, testPassword); err != nil {
		t.Fatal(err)
	}
	after, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	updated := after.Items()[0]
	reader, err := after.Open(updated.Name)
	if err != nil {
		_ = after.Close()
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(reader)
	_ = reader.Close()
	_ = after.Close()
	if readErr != nil || !bytes.Equal(got, want) {
		t.Fatalf("rotated payload did not round-trip: %v", readErr)
	}
	newFile, err := os.Open(collection)
	if err != nil {
		t.Fatal(err)
	}
	newCiphertext := make([]byte, encodedRecordSize(updated.Size))
	if _, err := newFile.ReadAt(newCiphertext, updated.Offset); err != nil {
		_ = newFile.Close()
		t.Fatal(err)
	}
	_ = newFile.Close()
	if bytes.Equal(oldCiphertext, newCiphertext) {
		t.Fatal("full DEK rotation preserved the old encrypted payload")
	}
	if err := (Service{}).Verify(collection, testPassword); err != nil {
		t.Fatalf("rotated collection failed integrity verification: %v", err)
	}
}

func TestCompactionRejectsDamagedLivePayload(t *testing.T) {
	collection, _ := createTestVault(t, []byte("must not compact corrupted data"))
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := session.Items()[0]
	_ = session.Close()
	file, err := os.OpenFile(collection, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	var value [1]byte
	position := entry.Offset + 4 + nonceSize + 1
	if _, err := file.ReadAt(value[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	value[0] ^= 0x20
	if _, err := file.WriteAt(value[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	before, err := os.ReadFile(collection)
	if err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Compact(collection, testPassword); err == nil {
		t.Fatal("compaction accepted a damaged live payload")
	}
	after, err := os.ReadFile(collection)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed compaction replaced the original container")
	}
}

func TestPVLT0002MigrationRejectsDamagedPayload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "damaged-v2.vault")
	payload := []byte("must be authenticated before migration")
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "legacy.bin", Size: int64(len(payload)), Hash: hashString(payload)}
	if err := writeInitialStream(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{entry.Name: bytes.NewReader(payload)}); err != nil {
		t.Fatal(err)
	}
	_, _, entries, _, err := readStreamIndex(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	position := entries[0].Offset + 4 + nonceSize + 1
	var value [1]byte
	if _, err := file.ReadAt(value[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	value[0] ^= 0x10
	if _, err := file.WriteAt(value[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := upgradeStreamV2ToV3(path, testPassword); err == nil {
		t.Fatal("migration accepted a damaged encrypted item")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed migration replaced the original container")
	}
}

func TestChangePasswordMigratesPVLT0002(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.vault")
	want := []byte("keep this v2 payload")
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "old.bin", Size: int64(len(want)), Hash: hashString(want)}
	if err := writeInitialStream(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{"old.bin": bytes.NewReader(want)}); err != nil {
		t.Fatal(err)
	}
	newPassword := "v3-password"
	if err := (Service{}).ChangePassword(path, testPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(path, newPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	reader, err := session.Open("old.bin")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	_ = reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("PVLT0002 migration changed file content")
	}
}

func TestChangePasswordMigratesDirectKeyPVLT0003WithoutReencryptingPayload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "direct-v3.vault")
	data := bytes.Repeat([]byte("legacy PVLT0003 payload"), 64)
	salt := bytes.Repeat([]byte{0x5a}, saltSize)
	var rounds [8]byte
	binary.BigEndian.PutUint64(rounds[:], iterations)
	header := append([]byte(streamV3Magic), salt...)
	header = append(header, rounds[:]...)
	aead, err := streamAEAD(testPassword, salt, iterations)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "legacy.bin", Size: int64(len(data)), Hash: hashString(data)}
	if err := createStreamV3Atomically(path, header, aead, []Entry{entry}, nil, map[string]io.Reader{"legacy.bin": bytes.NewReader(data)}); err != nil {
		t.Fatal(err)
	}
	legacy, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, legacyEntries, _, _, err := readStreamV3IndexFile(legacy, testPassword)
	if err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	oldRecord := make([]byte, encodedRecordSize(entry.Size))
	if _, err := legacy.ReadAt(oldRecord, legacyEntries[0].Offset); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	_ = legacy.Close()

	newPassword := "wrapped-v3-password"
	if err := (Service{}).ChangePassword(path, testPassword, newPassword); err != nil {
		t.Fatal(err)
	}
	migrated, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, entries, _, _, err := readStreamV3IndexFile(migrated, newPassword)
	if err != nil {
		_ = migrated.Close()
		t.Fatal(err)
	}
	newRecord := make([]byte, encodedRecordSize(entries[0].Size))
	if _, err := migrated.ReadAt(newRecord, entries[0].Offset); err != nil {
		_ = migrated.Close()
		t.Fatal(err)
	}
	_ = migrated.Close()
	if !bytes.Equal(oldRecord, newRecord) {
		t.Fatal("PVLT0003 migration re-encrypted the existing payload")
	}
}

func TestPVLT0003AppendImportKeepsExistingPayloadOffset(t *testing.T) {
	collection, _ := createTestVault(t, []byte("already stored"))
	before, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	oldOffset := before.Items()[0].Offset
	_ = before.Close()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "new.bin"), []byte("append me"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: filepath.Dir(collection), Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	after, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	var gotOffset int64
	for _, item := range after.Items() {
		if item.Name == "file.bin" {
			gotOffset = item.Offset
		}
	}
	if gotOffset != oldOffset {
		t.Fatalf("existing payload moved during append: before=%d after=%d", oldOffset, gotOffset)
	}
	reader, err := after.Open("new.bin")
	if err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
}

func TestPVLT0003DeltaIndexesAndCheckpoints(t *testing.T) {
	collection, _ := createTestVault(t, []byte("checkpoint payload"))
	file, err := os.OpenFile(collection, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	header, aead, entries, tags, previous, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Entry{entries[0].Name: entries[0]}
	for sequence := uint64(2); sequence <= streamV3CheckpointInterval+1; sequence++ {
		nextEntries := entries
		sources := map[string]io.Reader(nil)
		if sequence == 2 {
			nextEntries = nil
		} else if sequence == 3 {
			payload := []byte("replacement after tombstone")
			entry := Entry{Name: "new.bin", Size: int64(len(payload)), Hash: hashString(payload)}
			nextEntries = []Entry{entry}
			sources = map[string]io.Reader{entry.Name: bytes.NewReader(payload)}
		}
		end := previous.FooterOffset + previous.FooterSize
		if _, err := file.Seek(end, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if err := appendStreamV3Contents(file, header, aead, byName, nextEntries, tags, sources, previous); err != nil {
			t.Fatalf("append sequence %d: %v", sequence, err)
		}
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		footerOffset := info.Size() - streamV3CommitRecordSize
		var ok bool
		previous, entries, tags, ok = readStreamV3CommitAt(file, info.Size(), footerOffset, header, aead, int64(len(header)))
		if !ok {
			t.Fatalf("could not read sequence %d", sequence)
		}
		sealedIndex := make([]byte, previous.IndexLength)
		if _, err := file.ReadAt(sealedIndex, previous.IndexOffset); err != nil {
			t.Fatal(err)
		}
		plain, err := aead.Open(nil, sealedIndex[:nonceSize], sealedIndex[nonceSize:], streamV3IndexAAD(header))
		if err != nil {
			t.Fatal(err)
		}
		var manifest streamV3Manifest
		if err := json.Unmarshal(plain, &manifest); err != nil {
			t.Fatal(err)
		}
		wantMode := "delta"
		if sequence%streamV3CheckpointInterval == 0 {
			wantMode = "snapshot"
		}
		if manifest.IndexMode != wantMode {
			t.Fatalf("sequence %d uses index mode %q, want %q", sequence, manifest.IndexMode, wantMode)
		}
		if sequence == 2 && len(entries) != 0 {
			t.Fatal("delta replay did not apply the tombstone")
		}
		if sequence == 3 && (len(entries) != 1 || entries[0].Name != "new.bin") {
			t.Fatal("delta replay did not apply the upsert")
		}
		byName = make(map[string]Entry, len(entries))
		for _, entry := range entries {
			byName[entry.Name] = entry
		}
	}
	finalHeader, _, finalEntries, _, finalCommit, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !isWrappedStreamV3Header(finalHeader) || finalCommit.Sequence != streamV3CheckpointInterval+1 || len(finalEntries) != 1 || finalEntries[0].Name != "new.bin" {
		t.Fatal("checkpoint chain did not reconstruct the latest collection")
	}
	usage, err := (Service{}).StorageUsage(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	assertStorageUsagePartition(t, usage)
	if usage.TotalTransactions != streamV3CheckpointInterval+1 || usage.TransactionsAfterCheckpoint != 1 || usage.HistoricalMetadataBytes == 0 {
		t.Fatalf("checkpoint history accounting is incorrect: %+v", usage)
	}
}

func TestPVLT0003DefersItemCorruptionDetectionUntilRead(t *testing.T) {
	collection, _ := createTestVault(t, []byte("first committed object"))
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "new.bin"), []byte("second transaction payload"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: filepath.Dir(collection), Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	var entry Entry
	for _, item := range session.Items() {
		if item.Name == "new.bin" {
			entry = item
		}
	}
	_ = session.Close()
	file, err := os.OpenFile(collection, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	position := entry.Offset + 4 + nonceSize + 1
	if _, err := file.ReadAt(b[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	b[0] ^= 0x40
	if _, err := file.WriteAt(b[:], position); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	session, err = (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatalf("fast open should not reread encrypted payloads: %v", err)
	}
	reader, err := session.Open("new.bin")
	if err != nil {
		_ = session.Close()
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, reader)
	_ = reader.Close()
	_ = session.Close()
	if readErr == nil || !strings.Contains(readErr.Error(), "authentication") {
		t.Fatalf("expected item authentication failure on read, got %v", readErr)
	}
	if err := (Service{}).Verify(collection, testPassword); err == nil {
		t.Fatal("full verification accepted a damaged item")
	}
}

func TestPVLT0003CorruptFooterSignatureIsNotTreatedAsIncompleteTail(t *testing.T) {
	collection, _ := createTestVault(t, []byte("footer integrity"))
	file, err := os.OpenFile(collection, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	header, aead, entries, tags, previous, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	byName := map[string]Entry{entries[0].Name: entries[0]}
	end := previous.FooterOffset + previous.FooterSize
	if _, err := file.Seek(end, io.SeekStart); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := appendStreamV3Contents(file, header, aead, byName, entries, tags, nil, previous); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	footerOffset := info.Size() - streamV3CommitRecordSize
	var signature [1]byte
	if _, err := file.ReadAt(signature[:], footerOffset); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	signature[0] ^= 0x01
	if _, err := file.WriteAt(signature[:], footerOffset); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	if _, err := (Service{}).OpenSession(collection, testPassword); err == nil || !strings.Contains(err.Error(), "corrupt PVLT0003 commit") {
		t.Fatalf("expected corrupt committed footer to be reported, got %v", err)
	}
}

func TestPVLT0003UnsealedFooterIsTreatedAsIncompleteTail(t *testing.T) {
	collection, _ := createTestVault(t, []byte("last confirmed version"))
	file, err := os.OpenFile(collection, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	header, aead, entries, tags, previous, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	byName := map[string]Entry{entries[0].Name: entries[0]}
	if _, err := file.Seek(previous.FooterOffset+previous.FooterSize, io.SeekStart); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := appendStreamV3Contents(file, header, aead, byName, entries, tags, nil, previous); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Truncate(info.Size() - streamV3CommitSealSize); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatalf("unsealed commit should recover the previous version: %v", err)
	}
	defer session.Close()
	if items := session.Items(); len(items) != 1 || items[0].Name != "file.bin" {
		t.Fatal("recovery did not expose the last confirmed version")
	}
}

func TestEntryCountLimitIsSymmetric(t *testing.T) {
	entries := make([]Entry, maxEntries+1)
	output, err := os.CreateTemp(t.TempDir(), "index-limit-*")
	if err != nil {
		t.Fatal(err)
	}
	err = writeStreamIndex(output, nil, nil, entries, nil)
	_ = output.Close()
	if err == nil || !strings.Contains(err.Error(), "too many items") {
		t.Fatalf("writer should reject %d entries, got %v", len(entries), err)
	}
	if err := appendStreamV3Contents(output, nil, nil, nil, entries, nil, nil, streamV3Commit{}); err == nil || !strings.Contains(err.Error(), "too many items") {
		t.Fatalf("PVLT0003 writer should reject %d entries, got %v", len(entries), err)
	}
	plain, err := json.Marshal(streamManifest{Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseStreamManifest(plain, 1<<30); err == nil || !strings.Contains(err.Error(), "too many items") {
		t.Fatalf("reader should reject %d entries, got %v", len(entries), err)
	}
}

func TestImport100000FilesLoad(t *testing.T) {
	if os.Getenv("PHOTOVAULT_LOAD_TEST") != "1" {
		t.Skip("set PHOTOVAULT_LOAD_TEST=1 to run the 100,000-file import")
	}
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100_000; i++ {
		name := filepath.Join(source, fmt.Sprintf("%06d.bin", i))
		if err := os.WriteFile(name, []byte(fmt.Sprintf("%06d", i)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(filepath.Join(destination, archiveName), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if got := len(session.Items()); got != 100_000 {
		t.Fatalf("expected 100000 items, got %d", got)
	}
}

func FuzzLegacyVaultDecoder(f *testing.F) {
	f.Add([]byte(""), "key")
	f.Add([]byte(magic), "key")
	f.Fuzz(func(t *testing.T, data []byte, key string) {
		if len(data) > 2<<20 || len(key) > 4096 {
			t.Skip()
		}
		_, _ = decode(data, key)
	})
}

func FuzzStreamIndexParser(f *testing.F) {
	header, aead, err := newStreamCipher("fuzz-key")
	if err != nil {
		f.Fatal(err)
	}
	seedPath := filepath.Join(f.TempDir(), "seed.vault")
	if err := writeInitialStream(seedPath, header, aead, nil, nil, nil); err != nil {
		f.Fatal(err)
	}
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(streamMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 20<<20 {
			t.Skip()
		}
		path := filepath.Join(t.TempDir(), "fuzz.vault")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _ = readStreamIndexFile(file, "fuzz-key")
		_ = file.Close()
	})
}

func FuzzStreamV3CommitParser(f *testing.F) {
	header, aead, err := newStreamV3Cipher("fuzz-key")
	if err != nil {
		f.Fatal(err)
	}
	seedPath := filepath.Join(f.TempDir(), "seed-v3.vault")
	if err := createStreamV3Atomically(seedPath, header, aead, nil, nil, nil); err != nil {
		f.Fatal(err)
	}
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(streamV3Magic))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 20<<20 {
			t.Skip()
		}
		path := filepath.Join(t.TempDir(), "fuzz-v3.vault")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _, _ = readStreamV3IndexFile(file, "fuzz-key")
		_ = file.Close()
	})
}

func FuzzDecryptedStreamManifest(f *testing.F) {
	seed, err := json.Marshal(streamManifest{Entries: []Entry{{Name: "photo.jpg", Size: 0, Hash: strings.Repeat("0", 64), Offset: streamHeaderSize}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed, int64(streamHeaderSize+128))
	f.Add([]byte("{}"), int64(0))
	f.Fuzz(func(t *testing.T, plain []byte, indexOffset int64) {
		if len(plain) > maxIndexSize || indexOffset < 0 {
			t.Skip()
		}
		_, _, _ = parseStreamManifest(plain, indexOffset)
	})
}

// BenchmarkStreamReadSampledHeap samples Go HeapAlloc; it does not measure process RSS.
func BenchmarkStreamReadSampledHeap(b *testing.B) {
	root := b.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		b.Fatal(err)
	}
	content := bytes.Repeat([]byte("memory-benchmark"), (8<<20)/16)
	if err := os.WriteFile(filepath.Join(source, "payload.bin"), content, 0600); err != nil {
		b.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(destination, archiveName)
	b.ReportAllocs()
	b.ReportMetric(0, "sampled-heap-delta-B")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		runtime.GC()
		var before, sample runtime.MemStats
		runtime.ReadMemStats(&before)
		peak := before.HeapAlloc
		session, err := (Service{}).OpenSession(path, testPassword)
		if err != nil {
			b.Fatal(err)
		}
		reader, err := session.Open("payload.bin")
		if err != nil {
			b.Fatal(err)
		}
		buffer := make([]byte, streamChunkSize/4)
		for {
			_, readErr := reader.Read(buffer)
			runtime.ReadMemStats(&sample)
			if sample.HeapAlloc > peak {
				peak = sample.HeapAlloc
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				b.Fatal(readErr)
			}
		}
		b.ReportMetric(float64(peak-before.HeapAlloc), "sampled-heap-delta-B")
		_ = reader.Close()
		_ = session.Close()
	}
}

func BenchmarkStreamV3IndexOpen8MiB(b *testing.B) {
	root := b.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		b.Fatal(err)
	}
	content := bytes.Repeat([]byte("m"), 8<<20)
	if err := os.WriteFile(filepath.Join(source, "payload.bin"), content, 0600); err != nil {
		b.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(destination, archiveName)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := (Service{}).OpenSession(path, testPassword)
		if err != nil {
			b.Fatal(err)
		}
		if err := session.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamV3IndexOpen31CommitDeltaChain(b *testing.B) {
	root := b.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "payload.bin"), []byte("delta-chain-benchmark"), 0600); err != nil {
		b.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(destination, archiveName)
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		b.Fatal(err)
	}
	header, aead, entries, tags, previous, err := readStreamV3IndexFile(file, testPassword)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		b.Fatal(err)
	}
	oldByName := make(map[string]Entry, len(entries))
	for _, entry := range entries {
		oldByName[entry.Name] = entry
	}
	for sequence := 2; sequence <= streamV3CheckpointInterval-1; sequence++ {
		updatedEntries := append([]Entry(nil), entries...)
		if err := appendStreamV3Contents(file, header, aead, oldByName, updatedEntries, tags, nil, previous); err != nil {
			_ = file.Close()
			b.Fatal(err)
		}
		entries = updatedEntries
		_, _, _, _, previous, err = readStreamV3IndexFile(file, testPassword)
		if err != nil {
			_ = file.Close()
			b.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := (Service{}).OpenSession(path, testPassword)
		if err != nil {
			b.Fatal(err)
		}
		if err := session.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStorageUsageFiles(b *testing.B) {
	root := b.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		b.Fatal(err)
	}
	fileCount := 1000
	if value := os.Getenv("KEEPER_BENCH_FILE_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 100_000 {
			b.Fatalf("KEEPER_BENCH_FILE_COUNT must be between 1 and 100000: %q", value)
		}
		fileCount = parsed
	}
	maxTestBytes := int64(512 << 20)
	if value := os.Getenv("KEEPER_TEST_MAX_BYTES"); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed <= 0 {
			b.Fatalf("KEEPER_TEST_MAX_BYTES must be positive: %q", value)
		}
		maxTestBytes = parsed
	}
	if int64(fileCount)*512 > maxTestBytes {
		b.Fatalf("estimated benchmark data exceeds KEEPER_TEST_MAX_BYTES: files=%d limit=%d", fileCount, maxTestBytes)
	}
	for i := 0; i < fileCount; i++ {
		name := fmt.Sprintf("item-%06d.bin", i)
		content := []byte(fmt.Sprintf("deterministic-payload-%06d", i))
		if err := os.WriteFile(filepath.Join(source, name), content, 0600); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(destination, archiveName)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		usage, err := (Service{}).StorageUsage(path, testPassword)
		if err != nil {
			b.Fatal(err)
		}
		if !usage.AccountingComplete || usage.ActiveFileCount != fileCount {
			b.Fatalf("unexpected benchmark accounting result: %+v", usage)
		}
	}
}

func TestRestoreRejectsSHA256Mismatch(t *testing.T) {
	collection, destination := createTestVault(t, []byte("hash-me"))
	if err := os.MkdirAll(destination, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(destination, "file.bin")
	if err := os.WriteFile(target, []byte("keep-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := rewriteV3ManifestHashForTest(collection, testPassword, "file.bin", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Restore(RestoreOptions{Collection: collection, Destination: destination, Key: testPassword}); err == nil {
		t.Fatal("restore accepted a validly encrypted index with a wrong item hash")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep-existing" {
		t.Fatalf("existing file changed: %q", got)
	}
}

func rewriteV3ManifestHashForTest(path, password, name, replacement string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	header, aead, _, _, commit, err := readStreamV3IndexFile(file, password)
	if err != nil {
		return err
	}
	index := make([]byte, commit.IndexLength)
	if _, err := file.ReadAt(index, commit.IndexOffset); err != nil {
		return err
	}
	plain, err := aead.Open(nil, index[:nonceSize], index[nonceSize:], streamV3IndexAAD(header))
	if err != nil {
		return err
	}
	var manifest streamV3Manifest
	if err := json.Unmarshal(plain, &manifest); err != nil {
		return err
	}
	for i := range manifest.Entries {
		if manifest.Entries[i].Name == name {
			manifest.Entries[i].Hash = replacement
		}
	}
	for i := range manifest.Upserts {
		if manifest.Upserts[i].Name == name {
			manifest.Upserts[i].Hash = replacement
		}
	}
	if commit.Sequence > 1 {
		previous := sha256.Sum256(commit.Footer[:])
		manifest.PreviousCommitHash = hex.EncodeToString(previous[:])
	}
	if manifest.IntegrityMode != "records" {
		start := commit.HeaderSize
		if commit.Sequence > 1 {
			start = commit.PreviousOffset + streamV3FooterSize
			var previousSeal [streamV3CommitSealSize]byte
			if _, err := file.ReadAt(previousSeal[:], commit.PreviousOffset+streamV3FooterSize); err == nil && string(previousSeal[:]) == streamV3CommitSealMagic {
				start = commit.PreviousOffset + streamV3CommitRecordSize
			}
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, io.NewSectionReader(file, start, commit.IndexOffset-start)); err != nil {
			return err
		}
		manifest.TransactionDigest = hex.EncodeToString(digest.Sum(nil))
	}
	plain, err = json.Marshal(manifest)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := aead.Seal(nil, nonce, plain, streamV3IndexAAD(header))
	block := append(nonce, sealed...)
	if int64(len(block)) != commit.IndexLength {
		return errors.New("test mutation changed index length")
	}
	if _, err := file.WriteAt(block, commit.IndexOffset); err != nil {
		return err
	}
	return file.Sync()
}
