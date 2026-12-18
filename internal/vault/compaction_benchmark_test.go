package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

const largeCompactionBenchmarkSeed int64 = 20261215

// BenchmarkCompactionLarge measures bounded compaction of a reproducible
// container with half its payload deleted. Setup and post-compaction integrity
// verification are deliberately outside the timed interval. The benchmark is
// opt-in because it writes several times the configured payload size to disk.
func BenchmarkCompactionLarge(b *testing.B) {
	value := os.Getenv("KEEPER_COMPACTION_BENCH_BYTES")
	if value == "" {
		b.Skip("set KEEPER_COMPACTION_BENCH_BYTES to run the disk-intensive benchmark")
	}
	payloadBytes, err := strconv.ParseInt(value, 10, 64)
	if err != nil || payloadBytes < 2<<20 || payloadBytes > 100<<30 {
		b.Fatalf("KEEPER_COMPACTION_BENCH_BYTES must be between 2 MiB and 100 GiB: %q", value)
	}
	if b.N != 1 {
		b.Fatalf("use -benchtime=1x; large fixtures must be recreated between measured compactions (got %d iterations)", b.N)
	}
	maxTestBytes := int64(512 << 20)
	if value := os.Getenv("KEEPER_TEST_MAX_BYTES"); value != "" {
		maxTestBytes, err = strconv.ParseInt(value, 10, 64)
		if err != nil || maxTestBytes <= 0 {
			b.Fatalf("KEEPER_TEST_MAX_BYTES must be a positive integer: %q", value)
		}
	}
	// Space is needed simultaneously for plaintext source, initial encrypted
	// container, compacted candidate, and modest filesystem/metadata headroom.
	spaceBudget := payloadBytes*3 + 256<<20
	if spaceBudget > maxTestBytes {
		b.Fatalf("estimated large-benchmark disk use %d exceeds KEEPER_TEST_MAX_BYTES=%d", spaceBudget, maxTestBytes)
	}

	b.StopTimer()
	root := b.TempDir()
	source := filepath.Join(root, "source")
	destination := filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		b.Fatal(err)
	}
	keepBytes := payloadBytes / 2
	removeBytes := payloadBytes - keepBytes
	keepHash, err := writeCompactionBenchFixture(filepath.Join(source, "keep.bin"), keepBytes, largeCompactionBenchmarkSeed)
	if err != nil {
		b.Fatal(err)
	}
	removeHash, err := writeCompactionBenchFixture(filepath.Join(source, "remove.bin"), removeBytes, largeCompactionBenchmarkSeed+1)
	if err != nil {
		b.Fatal(err)
	}
	service := Service{}
	if _, err := service.Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(destination, archiveName)
	if err := service.Delete(path, testPassword, "remove.bin"); err != nil {
		b.Fatal(err)
	}
	before, err := service.StorageUsage(path, testPassword)
	if err != nil {
		b.Fatal(err)
	}
	if !before.AccountingComplete || before.ActivePlaintextBytes != keepBytes || before.ActiveFileCount != 1 {
		b.Fatalf("unexpected pre-compaction usage: %+v", before)
	}

	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	peakHeap := memory.HeapAlloc
	progressSamples := 0
	b.ReportAllocs()
	b.ResetTimer()
	started := time.Now()
	err = service.CompactWithOptions(path, testPassword, CompactionOptions{
		Context: context.Background(),
		Progress: func(CompactionProgress) {
			progressSamples++
			runtime.ReadMemStats(&memory)
			if memory.HeapAlloc > peakHeap {
				peakHeap = memory.HeapAlloc
			}
		},
	})
	compactElapsed := time.Since(started)
	b.StopTimer()
	if err != nil {
		b.Fatal(err)
	}
	after, err := service.StorageUsage(path, testPassword)
	if err != nil {
		b.Fatal(err)
	}
	if !after.AccountingComplete || after.ActivePlaintextBytes != keepBytes || after.ActiveFileCount != 1 {
		b.Fatalf("unexpected post-compaction usage: %+v", after)
	}
	if err := service.Verify(path, testPassword); err != nil {
		b.Fatalf("post-compaction integrity verification failed: %v", err)
	}
	if after.LogicalBytes >= before.LogicalBytes {
		b.Fatalf("compaction did not shrink container: before=%d after=%d", before.LogicalBytes, after.LogicalBytes)
	}
	reclaimed, exact := ReclaimedStorageBytes(before, after)
	amp := float64(after.LogicalBytes) / float64(after.ActivePlaintextBytes)
	throughput := float64(after.ActiveEncryptedBlockBytes) / compactElapsed.Seconds() / (1 << 20)
	b.ReportMetric(throughput, "MiB/s")
	b.ReportMetric(float64(peakHeap), "sampled-peak-heap-B")
	b.ReportMetric(float64(reclaimed), "reclaimed-B")
	b.ReportMetric(float64(after.LogicalBytes), "compact-file-B")
	b.ReportMetric(amp, "file-write-amp")
	b.Logf("seed=%d payload-bytes=%d keep-sha256=%s removed-sha256=%s before-logical-bytes=%d after-logical-bytes=%d reclaimed-bytes=%d allocated-size-exact=%t compact-duration=%s progress-samples=%d sampled-peak-heap-bytes=%d file-write-amplification=%.6f",
		largeCompactionBenchmarkSeed, payloadBytes, keepHash, removeHash, before.LogicalBytes, after.LogicalBytes, reclaimed, exact, compactElapsed, progressSamples, peakHeap, amp)
}

func writeCompactionBenchFixture(path string, size int64, seed int64) (string, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	closeWithError := func(primary error) (string, error) {
		if closeErr := file.Close(); primary == nil {
			primary = closeErr
		}
		return "", primary
	}
	rng := rand.New(rand.NewSource(seed))
	digest := sha256.New()
	buffer := make([]byte, 1<<20)
	for remaining := size; remaining > 0; {
		chunkSize := int64(len(buffer))
		if remaining < chunkSize {
			chunkSize = remaining
		}
		chunk := buffer[:int(chunkSize)]
		if _, err := rng.Read(chunk); err != nil {
			return closeWithError(err)
		}
		if _, err := digest.Write(chunk); err != nil {
			return closeWithError(err)
		}
		if _, err := file.Write(chunk); err != nil {
			return closeWithError(err)
		}
		remaining -= chunkSize
	}
	if err := file.Sync(); err != nil {
		return closeWithError(err)
	}
	if err := file.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
