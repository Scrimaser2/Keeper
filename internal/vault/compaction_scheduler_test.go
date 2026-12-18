package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultAutomaticCompactionSettings(t *testing.T) {
	settings := DefaultAutomaticCompactionSettings()
	if !settings.Enabled || settings.MinimumReclaimableBytes != 100<<20 || settings.FragmentationThreshold != 0.20 || settings.PriorityFragmentationThreshold != 0.50 || settings.IdleDelay != 30*time.Second || settings.Cooldown != 10*time.Minute {
		t.Fatalf("default policy differs from the requested starting values: %+v", settings)
	}
	if settings.SmallContainerMaximumBytes <= 0 || settings.SmallContainerMinimumReclaim <= 0 {
		t.Fatalf("small-container exceptions were not configured: %+v", settings)
	}
}

func TestEvaluateAutomaticCompactionPolicy(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	settings := DefaultAutomaticCompactionSettings()
	usage := StorageUsage{
		LogicalBytes:       500 << 20,
		ReclaimableBytes:   100 << 20,
		RequiredFreeBytes:  20 << 20,
		ActiveFileCount:    2,
		Fragmentation:      0.20,
		AccountingComplete: true,
	}
	blockers := AutomaticCompactionBlockers{SessionAvailable: true, FreeSpaceKnown: true, AvailableBytes: 100 << 20}
	decision := EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if !decision.Eligible || decision.Priority || decision.Reason != AutomaticCompactionReady {
		t.Fatalf("ordinary threshold did not become eligible: %+v", decision)
	}
	usage.Fragmentation = 0.50
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if !decision.Eligible || !decision.Priority || decision.Reason != AutomaticCompactionPriority {
		t.Fatalf("priority threshold did not become eligible: %+v", decision)
	}
	blockers.CriticalOperation = true
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if decision.Eligible || decision.Reason != AutomaticCompactionCriticalOperation {
		t.Fatalf("priority compaction ignored a critical operation: %+v", decision)
	}
	blockers.CriticalOperation = false
	blockers.AvailableBytes = usage.RequiredFreeBytes - 1
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if decision.Eligible || decision.Reason != AutomaticCompactionInsufficientSpace {
		t.Fatalf("insufficient free space did not block compaction: %+v", decision)
	}
	blockers.AvailableBytes = 100 << 20
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), now.Add(-time.Minute))
	if decision.Eligible || decision.Reason != AutomaticCompactionCooldown || decision.WaitUntil.IsZero() {
		t.Fatalf("cooldown was not enforced: %+v", decision)
	}
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Second), time.Time{})
	if decision.Eligible || decision.Reason != AutomaticCompactionIdleDelay {
		t.Fatalf("idle debounce was not enforced: %+v", decision)
	}
	usage.LogicalBytes = 8 << 20
	usage.ReclaimableBytes = 2 << 20
	usage.Fragmentation = 0.25
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if !decision.Eligible || decision.Reason != AutomaticCompactionReady {
		t.Fatalf("small-container exception did not bypass the 100 MiB minimum: %+v", decision)
	}
	usage.ActiveFileCount = 0
	usage.ReclaimableBytes = 1
	usage.Fragmentation = 0
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if !decision.Eligible || !decision.Priority {
		t.Fatalf("empty-container exception did not permit reclamation: %+v", decision)
	}
	usage.AccountingComplete = false
	usage.UnknownBytes = 1
	decision = EvaluateAutomaticCompaction(usage, settings, blockers, now, now.Add(-time.Minute), time.Time{})
	if decision.Eligible || decision.Reason != AutomaticCompactionDamaged {
		t.Fatalf("incomplete accounting did not block compaction: %+v", decision)
	}
}

func TestAutomaticCompactorRunsAfterDebounce(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("automatic-compaction-fixture\x00"), 128<<10))
	if err := (Service{}).Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	settings := DefaultAutomaticCompactionSettings()
	settings.MinimumReclaimableBytes = 1
	settings.FragmentationThreshold = 0
	settings.PriorityFragmentationThreshold = 0.5
	settings.IdleDelay = 25 * time.Millisecond
	settings.Cooldown = time.Minute
	settings.IOBytesPerSecond = 0
	statuses := make(chan AutomaticCompactionStatus, 16)
	compactor := NewAutomaticCompactor(session, settings, func(status AutomaticCompactionStatus) {
		select {
		case statuses <- status:
		default:
		}
	})
	defer compactor.Close()
	for i := 0; i < 10; i++ {
		compactor.NotifyChange()
	}
	deadline := time.After(15 * time.Second)
	for {
		select {
		case status := <-statuses:
			if status.State != AutomaticCompactionComplete {
				continue
			}
			if status.FreedBytes <= 0 || status.Usage == nil || status.Usage.LogicalBytes == 0 {
				t.Fatalf("automatic compaction did not publish actual reclaimed bytes and refreshed usage: %+v", status)
			}
			stat, err := os.Stat(collection)
			if err != nil {
				t.Fatal(err)
			}
			if stat.Size() != status.Usage.LogicalBytes {
				t.Fatalf("reported logical size differs from the published container: got=%d want=%d", status.Usage.LogicalBytes, stat.Size())
			}
			return
		case <-deadline:
			t.Fatal("automatic compaction did not finish before deadline")
		}
	}
}

func TestAutomaticCompactorDefersWhileCollectionLockIsHeld(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("busy-lock-fixture\x00"), 128<<10))
	if err := (Service{}).Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	unlock, err := lockCollection(collection)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	settings := DefaultAutomaticCompactionSettings()
	settings.MinimumReclaimableBytes = 1
	settings.FragmentationThreshold = 0
	settings.IdleDelay = 10 * time.Millisecond
	settings.Cooldown = time.Minute
	settings.RetryLimit = 1
	settings.IOBytesPerSecond = 0
	statuses := make(chan AutomaticCompactionStatus, 16)
	compactor := NewAutomaticCompactor(session, settings, func(status AutomaticCompactionStatus) {
		select {
		case statuses <- status:
		default:
		}
	})
	defer compactor.Close()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case status := <-statuses:
			if status.State == AutomaticCompactionRetrying {
				return
			}
		case <-deadline:
			t.Fatal("automatic compaction did not report a bounded retry for an incompatible lock")
		}
	}
}

func TestCriticalOperationCancelsAutomaticCompactionRetryBackoff(t *testing.T) {
	collection, _ := createTestVault(t, bytes.Repeat([]byte("retry-cancel-fixture\x00"), 128<<10))
	if err := (Service{}).Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	unlock, err := lockCollection(collection)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	settings := DefaultAutomaticCompactionSettings()
	settings.MinimumReclaimableBytes = 1
	settings.FragmentationThreshold = 0
	settings.IdleDelay = 10 * time.Millisecond
	settings.RetryLimit = 3
	settings.IOBytesPerSecond = 0
	statuses := make(chan AutomaticCompactionStatus, 16)
	compactor := NewAutomaticCompactor(session, settings, func(status AutomaticCompactionStatus) {
		select {
		case statuses <- status:
		default:
		}
	})
	defer compactor.Close()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case status := <-statuses:
			if status.State != AutomaticCompactionRetrying {
				continue
			}
			release := compactor.BeginCriticalOperation()
			defer release()
			quietPeriod := time.NewTimer(300 * time.Millisecond)
			defer quietPeriod.Stop()
			for {
				select {
				case retry := <-statuses:
					if retry.State == AutomaticCompactionRetrying {
						t.Fatal("compaction retried while a critical operation was active")
					}
				case <-quietPeriod.C:
					return
				}
			}
		case <-deadline:
			t.Fatal("automatic compaction did not enter retry backoff")
		}
	}
}

func TestCriticalOperationCancelsAutomaticCompactionBeforePublication(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	keep := bytes.Repeat([]byte("live-block-for-cancel-test\x00"), (8<<20)/27)
	remove := bytes.Repeat([]byte("dead-block-for-cancel-test\x00"), (1<<20)/27)
	if err := os.WriteFile(filepath.Join(source, "keep.bin"), keep, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "remove.bin"), remove, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	if err := (Service{}).Delete(collection, testPassword, "remove.bin"); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(collection)
	if err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	settings := DefaultAutomaticCompactionSettings()
	settings.MinimumReclaimableBytes = 1
	settings.FragmentationThreshold = 0
	settings.IdleDelay = 5 * time.Millisecond
	settings.Cooldown = time.Hour
	settings.IOBytesPerSecond = 1 << 20
	statuses := make(chan AutomaticCompactionStatus, 64)
	compactor := NewAutomaticCompactor(session, settings, func(status AutomaticCompactionStatus) {
		select {
		case statuses <- status:
		default:
		}
	})
	defer compactor.Close()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case status := <-statuses:
			if status.Progress.Stage != CompactionStageCopying || status.Progress.ProcessedBytes == 0 {
				continue
			}
			release := compactor.BeginCriticalOperation()
			settings.Enabled = false
			compactor.SetSettings(settings)
			criticalDeadline := time.After(5 * time.Second)
			for {
				select {
				case status := <-statuses:
					if status.State != AutomaticCompactionCriticalOperation {
						continue
					}
					release()
					after, err := os.ReadFile(collection)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(original, after) {
						t.Fatal("critical operation cancellation changed the source container")
					}
					leftovers, err := filepath.Glob(filepath.Join(destination, ".vault-v3-compact-*"))
					if err != nil {
						t.Fatal(err)
					}
					if len(leftovers) != 0 {
						t.Fatalf("cancellation left temporary files: %v", leftovers)
					}
					return
				case <-criticalDeadline:
					release()
					t.Fatal("automatic compaction did not stop after a critical operation began")
				}
			}
		case <-deadline:
			t.Fatal("automatic compaction did not reach cancellable record copying")
		}
	}
}
