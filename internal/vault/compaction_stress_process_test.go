package vault

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

const (
	compactionStressPathEnv   = "KEEPER_TEST_COMPACTION_STRESS_PATH"
	compactionStressRoundsEnv = "KEEPER_TEST_COMPACTION_STRESS_ROUNDS"
	compactionStressReady     = "keeper-compaction-stress-ready"
	compactionStressDone      = "keeper-compaction-stress-done"
)

// TestCompactionStressProcessHelper runs in child processes launched by
// TestCompetingCompactionsAcrossProcesses.
func TestCompactionStressProcessHelper(t *testing.T) {
	path := os.Getenv(compactionStressPathEnv)
	if path == "" {
		return
	}
	rounds, err := strconv.Atoi(os.Getenv(compactionStressRoundsEnv))
	if err != nil || rounds < 1 {
		t.Fatalf("invalid compaction stress round count %q", os.Getenv(compactionStressRoundsEnv))
	}
	session, err := (Service{}).OpenSession(path, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if _, err := fmt.Fprintln(os.Stdout, compactionStressReady); err != nil {
		t.Fatal(err)
	}
	start := bufio.NewScanner(os.Stdin)
	if !start.Scan() || start.Text() != "start" {
		t.Fatalf("child did not receive start signal: %v", start.Err())
	}
	for i := 0; i < rounds; i++ {
		if err := (Service{}).CompactSessionWithOptions(session, CompactionOptions{}); err != nil {
			t.Fatalf("compaction round %d failed: %v", i+1, err)
		}
	}
	if _, err := fmt.Fprintln(os.Stdout, compactionStressDone); err != nil {
		t.Fatal(err)
	}
}

func TestCompetingCompactionsAcrossProcesses(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	destination := filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("multi-process-compaction-stress\x00"), 128<<10)
	dead := bytes.Repeat([]byte("deleted-before-process-race\x00"), 128<<10)
	if err := os.WriteFile(filepath.Join(source, "live.bin"), want, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "dead.bin"), dead, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	collection := filepath.Join(destination, archiveName)
	if err := (Service{}).Delete(collection, testPassword, "dead.bin"); err != nil {
		t.Fatal(err)
	}

	type child struct {
		cmd    *exec.Cmd
		stdin  io.WriteCloser
		lines  chan string
		waited bool
	}
	const processCount = 3
	const roundsPerProcess = 4
	children := make([]*child, 0, processCount)
	for i := 0; i < processCount; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCompactionStressProcessHelper$")
		cmd.Env = append(os.Environ(),
			compactionStressPathEnv+"="+collection,
			compactionStressRoundsEnv+"="+strconv.Itoa(roundsPerProcess),
		)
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
		process := &child{cmd: cmd, stdin: stdin, lines: make(chan string, 4)}
		children = append(children, process)
		t.Cleanup(func() {
			_ = process.stdin.Close()
			if !process.waited {
				_ = process.cmd.Process.Kill()
				_ = process.cmd.Wait()
			}
		})
		go func(stdout io.Reader, lines chan<- string) {
			defer close(lines)
			scanner := bufio.NewScanner(stdout)
			for scanner.Scan() {
				lines <- scanner.Text()
			}
		}(stdout, process.lines)
	}

	for _, process := range children {
		select {
		case line, ok := <-process.lines:
			if !ok || line != compactionStressReady {
				t.Fatalf("child failed before readiness: line=%q open=%t", line, ok)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for compaction stress child readiness")
		}
	}
	for _, process := range children {
		if _, err := io.WriteString(process.stdin, "start\n"); err != nil {
			t.Fatal(err)
		}
	}
	for _, process := range children {
		select {
		case line, ok := <-process.lines:
			if !ok || line != compactionStressDone {
				t.Fatalf("child did not finish its compaction rounds: line=%q open=%t", line, ok)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("timed out waiting for competing compaction processes")
		}
		if err := process.cmd.Wait(); err != nil {
			t.Fatalf("compaction stress child failed: %v", err)
		}
		process.waited = true
	}

	if err := (Service{}).Verify(collection, testPassword); err != nil {
		t.Fatalf("container did not verify after competing compactions: %v", err)
	}
	session, err := (Service{}).OpenSession(collection, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	items := session.Items()
	if len(items) != 1 || items[0].Name != "live.bin" {
		t.Fatalf("competing compactions lost or resurrected entries: %+v", items)
	}
	reader, err := session.Open("live.bin")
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
		t.Fatal("competing compactions changed the surviving payload")
	}
}
