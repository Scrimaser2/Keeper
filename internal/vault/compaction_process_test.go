package vault

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	compactionLockHelperPathEnv = "KEEPER_TEST_COMPACTION_LOCK_PATH"
	compactionLockReadyText     = "keeper-compaction-lock-ready"
)

// TestCompactionLockProcessHelper runs only as a child of
// TestCompactionLockIsExclusiveAcrossProcesses.
func TestCompactionLockProcessHelper(t *testing.T) {
	path := os.Getenv(compactionLockHelperPathEnv)
	if path == "" {
		return
	}
	unlock, err := lockCollection(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := fmt.Fprintln(os.Stdout, compactionLockReadyText); err != nil {
		t.Fatal(err)
	}
	var release [1]byte
	if _, err := io.ReadFull(os.Stdin, release[:]); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestCompactionLockIsExclusiveAcrossProcesses(t *testing.T) {
	collection, _ := createTestVault(t, []byte("cross-process-compaction-lock-fixture"))
	if err := (Service{}).Delete(collection, testPassword, "file.bin"); err != nil {
		t.Fatal(err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestCompactionLockProcessHelper$")
	cmd.Env = append(os.Environ(), compactionLockHelperPathEnv+"="+collection)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childDone := make(chan error, 1)
	go func() { childDone <- cmd.Wait() }()
	waited := false
	t.Cleanup(func() {
		_ = stdin.Close()
		if !waited {
			_ = cmd.Process.Kill()
			<-childDone
		}
	})
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		if scanner.Scan() {
			ready <- scanner.Text()
			return
		}
		ready <- ""
	}()
	select {
	case status := <-ready:
		if status != compactionLockReadyText {
			t.Fatalf("child did not acquire the collection lock: status=%q", status)
		}
	case err := <-childDone:
		waited = true
		t.Fatalf("child exited before acquiring the collection lock: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child to acquire the collection lock")
	}

	err = (Service{}).CompactSessionWithOptions(session, CompactionOptions{
		Context: context.Background(),
		TryLock: true,
	})
	if !errors.Is(err, ErrCollectionBusy) {
		t.Fatalf("compaction did not defer while another process held the lock: %v", err)
	}
	if _, err := io.WriteString(stdin, "release"); err != nil {
		t.Fatal(err)
	}
	_ = stdin.Close()
	select {
	case err := <-childDone:
		waited = true
		if err != nil {
			t.Fatalf("lock-holder child failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child to release the collection lock")
	}

	if err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{TryLock: true}); err != nil {
		t.Fatalf("compaction did not proceed after the other process released its lock: %v", err)
	}
	if err := (Service{}).Verify(collection, testPassword); err != nil {
		t.Fatalf("container failed verification after cross-process compaction: %v", err)
	}
}
