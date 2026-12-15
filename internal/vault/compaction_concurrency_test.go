package vault

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCompactionSerializesConcurrentDeletionAtPublication(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	destination := filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("compaction-publication-writer-order\x00"), 4096)
	for name, data := range map[string][]byte{
		"keep.bin":          want,
		"delete-before.bin": []byte("already obsolete"),
		"delete-after.bin":  []byte("must be deleted after publication"),
	} {
		if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	if err := (Service{}).Delete(collection, testPassword, "delete-before.bin"); err != nil {
		t.Fatal(err)
	}

	compactSession, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer compactSession.Close()
	probeSession, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer probeSession.Close()

	publishing := make(chan struct{})
	resumePublication := make(chan struct{})
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumePublication) }) }
	t.Cleanup(resume)
	compactResult := make(chan error, 1)
	go func() {
		compactResult <- (Service{}).CompactSessionWithOptions(compactSession, CompactionOptions{
			Context: context.Background(),
			Progress: func(progress CompactionProgress) {
				if progress.Stage != CompactionStagePublishing {
					return
				}
				close(publishing)
				<-resumePublication
			},
		})
	}()
	select {
	case <-publishing:
	case err := <-compactResult:
		t.Fatalf("compaction ended before publication could be held: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for compaction to reach publication")
	}

	if err := (Service{}).CompactSessionWithOptions(probeSession, CompactionOptions{TryLock: true}); !errors.Is(err, ErrCollectionBusy) {
		t.Fatalf("second compaction was not excluded during publication: %v", err)
	}

	deleteStarted := make(chan struct{})
	deleteResult := make(chan error, 1)
	go func() {
		close(deleteStarted)
		deleteResult <- (Service{}).Delete(collection, testPassword, "delete-after.bin")
	}()
	<-deleteStarted
	select {
	case err := <-deleteResult:
		t.Fatalf("concurrent deletion completed before publication was released: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	resume()
	select {
	case err := <-compactResult:
		if err != nil {
			t.Fatalf("compaction failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for compaction to finish")
	}
	select {
	case err := <-deleteResult:
		if err != nil {
			t.Fatalf("queued deletion failed after publication: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for deletion to proceed after publication")
	}

	if err := (Service{}).Verify(collection, testPassword); err != nil {
		t.Fatalf("container did not verify after compaction and queued deletion: %v", err)
	}
	latest, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer latest.Close()
	items := latest.Items()
	if len(items) != 1 || items[0].Name != "keep.bin" {
		t.Fatalf("compaction lost or resurrected a concurrent deletion: %+v", items)
	}
	reader, err := latest.Open("keep.bin")
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if _, err := got.ReadFrom(reader); err != nil {
		_ = reader.Close()
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("compaction changed the surviving payload")
	}
}
