package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type shortWriteTestWriter struct{}

func (shortWriteTestWriter) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	return len(data) - 1, nil
}

func TestCopyEncryptedRecordRejectsShortWrite(t *testing.T) {
	input := bytes.NewReader([]byte("ciphertext-block"))
	err := copyEncryptedRecordWithContext(context.Background(), shortWriteTestWriter{}, input, int64(input.Len()), nil)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite, got %v", err)
	}
}

func TestCompactionFilesystemFailureBoundaries(t *testing.T) {
	tests := []struct {
		name      string
		point     string
		published bool
	}{
		{name: "payload copy error", point: "compaction.payload-copy"},
		{name: "candidate sync", point: "compaction.candidate-sync"},
		{name: "atomic rename", point: "compaction.rename"},
		{name: "directory sync after rename", point: "compaction.directory-sync", published: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := createCompactionFailureFixture(t)
			if err := (Service{}).Delete(path, testPassword, "file.bin"); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			injected := errors.New("injected " + test.point + " failure")
			hook := func(actual string) error {
				if actual == test.point {
					return injected
				}
				return nil
			}
			previous := faultInjectionErrorHook.Swap(&hook)
			t.Cleanup(func() { faultInjectionErrorHook.Store(previous) })

			if err := (Service{}).Compact(path, testPassword); !errors.Is(err, injected) {
				t.Fatalf("compaction did not return the injected boundary error: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if unchanged := bytes.Equal(before, after); unchanged == test.published {
				t.Fatalf("publication state mismatch: published=%t source-unchanged=%t", test.published, unchanged)
			}
			leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".vault-v3-compact-*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(leftovers) != 0 {
				t.Fatalf("failure left compaction candidates behind: %v", leftovers)
			}
			if err := (Service{}).Verify(path, testPassword); err != nil {
				t.Fatalf("container is not valid after %s failure: %v", test.name, err)
			}
			session, err := (Service{}).OpenSession(path, testPassword)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			items := session.Items()
			if len(items) != 1 || items[0].Name != "keep.bin" {
				t.Fatalf("compaction lost or resurrected entries after %s failure: %+v", test.name, items)
			}
			reader, err := session.Open("keep.bin")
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
			if !bytes.Equal(got, []byte("surviving-source-data")) {
				t.Fatalf("surviving payload changed after %s failure", test.name)
			}
		})
	}
}

func createCompactionFailureFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	destination := filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"keep.bin": []byte("surviving-source-data"),
		"file.bin": []byte("payload-to-delete"),
	} {
		if err := os.WriteFile(filepath.Join(source, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(destination, archiveName)
}

const (
	faultPointEnv  = "KEEPER_STORAGE_FAULT_POINT"
	faultActionEnv = "KEEPER_STORAGE_FAULT_ACTION"
	faultPathEnv   = "KEEPER_STORAGE_FAULT_PATH"
	faultInputEnv  = "KEEPER_STORAGE_FAULT_INPUT"
	faultNewKeyEnv = "KEEPER_STORAGE_FAULT_NEW_KEY"
	faultExitCode  = 91
)

// TestFaultInjectionSubprocess runs inside a child test process. Its hook exits
// without defers so the parent can verify the on-disk recovery contract.
func TestFaultInjectionSubprocess(t *testing.T) {
	point := os.Getenv(faultPointEnv)
	action := os.Getenv(faultActionEnv)
	if point == "" || action == "" {
		return
	}
	hook := func(actual string) {
		if actual == point {
			os.Exit(faultExitCode)
		}
	}
	faultInjectionHook.Store(&hook)
	path := os.Getenv(faultPathEnv)
	var err error
	switch action {
	case "append":
		_, err = (Service{}).Create(CreateOptions{Source: os.Getenv(faultInputEnv), Destination: filepath.Dir(path), Key: testPassword})
	case "rewrap":
		err = (Service{}).ChangePassword(path, testPassword, os.Getenv(faultNewKeyEnv))
	case "compact":
		err = (Service{}).Compact(path, testPassword)
	case "rotate":
		err = (Service{}).RotateDataKey(path, testPassword)
	case "migrate-v2":
		err = (Service{}).ChangePassword(path, testPassword, os.Getenv(faultNewKeyEnv))
	case "migrate-v3-wrap":
		err = (Service{}).ChangePassword(path, testPassword, os.Getenv(faultNewKeyEnv))
	default:
		err = fmt.Errorf("unknown fault action %q", action)
	}
	fmt.Fprintf(os.Stderr, "fault point %q was not reached; action error: %v\n", point, err)
	os.Exit(92)
}

func runFaultSubprocess(t *testing.T, action, point, path, input, newKey string) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestFaultInjectionSubprocess$")
	environment := make([]string, 0, len(os.Environ())+5)
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(key, "KEEPER_STORAGE_FAULT_") {
			continue
		}
		environment = append(environment, value)
	}
	environment = append(environment,
		faultPointEnv+"="+point,
		faultActionEnv+"="+action,
		faultPathEnv+"="+path,
		faultInputEnv+"="+input,
		faultNewKeyEnv+"="+newKey,
	)
	command.Env = environment
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != faultExitCode {
		t.Fatalf("fault subprocess did not exit at %q: err=%v output=%s", point, err, output)
	}
}

func cloneFaultContainer(t *testing.T, source, name string) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, archiveName)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireContainerOpens(t *testing.T, path, password string) (*Session, bool) {
	t.Helper()
	session, err := (Service{}).OpenSession(path, password)
	if err == nil {
		return session, true
	}
	return nil, false
}

func containerAcceptsPassword(path, password string) bool {
	session, err := (Service{}).OpenSession(path, password)
	if err != nil {
		return false
	}
	_ = session.Close()
	return true
}

func TestCrashConsistencyPVLT0003AppendCommitBoundaries(t *testing.T) {
	base, _ := createTestVault(t, []byte("confirmed payload"))
	if _, err := (Service{}).AddTag(base, testPassword, "confirmed-tag", []string{"file.bin"}); err != nil {
		t.Fatal(err)
	}
	points := []struct {
		name              string
		committedRequired bool
	}{
		{name: "append.payload-block"},
		{name: "append.payload"},
		{name: "append.index-write"},
		{name: "append.index-sync"},
		{name: "append.footer-write"},
		{name: "append.footer-sync"},
		{name: "append.seal-write"},
		{name: "append.seal-sync", committedRequired: true},
	}
	for _, point := range points {
		t.Run(point.name, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			incoming := filepath.Join(t.TempDir(), "incoming")
			if err := os.Mkdir(incoming, 0700); err != nil {
				t.Fatal(err)
			}
			newPayload := bytes.Repeat([]byte("new transaction"), (2*streamChunkSize+3)/len("new transaction"))
			if err := os.WriteFile(filepath.Join(incoming, "new.bin"), newPayload, 0600); err != nil {
				t.Fatal(err)
			}
			runFaultSubprocess(t, "append", point.name, path, incoming, "")
			session, ok := requireContainerOpens(t, path, testPassword)
			if !ok {
				t.Fatal("last confirmed container state did not reopen")
			}
			items := session.Items()
			if len(items) != 1 && len(items) != 2 {
				_ = session.Close()
				t.Fatalf("unexpected recovered item count: %d", len(items))
			}
			hasNew := false
			for _, item := range items {
				if item.Name == "new.bin" {
					hasNew = true
					reader, err := session.Open("new.bin")
					if err != nil {
						_ = session.Close()
						t.Fatal(err)
					}
					newGot, err := io.ReadAll(reader)
					_ = reader.Close()
					if err != nil || !bytes.Equal(newGot, newPayload) {
						_ = session.Close()
						t.Fatalf("committed append payload changed: err=%v", err)
					}
				}
				if item.Name == "file.bin" && !containsTag(item.Tags, "confirmed-tag") {
					_ = session.Close()
					t.Fatal("confirmed tag link was lost after append crash")
				}
			}
			if point.committedRequired && !hasNew {
				_ = session.Close()
				t.Fatal("synced footer seal did not retain the confirmed transaction")
			}
			if _, ok := findTagByName(session.Tags(), "confirmed-tag"); !ok {
				_ = session.Close()
				t.Fatal("confirmed tag catalog was lost after append crash")
			}
			reader, err := session.Open("file.bin")
			if err != nil {
				_ = session.Close()
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			_ = reader.Close()
			_ = session.Close()
			if err != nil || !bytes.Equal(got, []byte("confirmed payload")) {
				t.Fatalf("confirmed payload changed after append crash: err=%v data=%q", err, got)
			}
			if _, err := (Service{}).CreateTag(path, testPassword, "recovered-write"); err != nil {
				t.Fatalf("write did not recover after process crash: %v", err)
			}
		})
	}
}

func TestCrashConsistencyPasswordRewrapBoundaries(t *testing.T) {
	base, _ := createTestVault(t, []byte("password rotation payload"))
	points := []struct {
		name        string
		oldRequired bool
		newRequired bool
	}{
		{name: "keyslot.new-write", oldRequired: true},
		{name: "keyslot.new-sync", oldRequired: true, newRequired: true},
		{name: "keyslot.old-clear", newRequired: true},
		{name: "keyslot.old-clear-sync", newRequired: true},
	}
	for _, point := range points {
		t.Run(point.name, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			newPassword := "rotated-test-password"
			runFaultSubprocess(t, "rewrap", point.name, path, "", newPassword)
			oldOK := containerAcceptsPassword(path, testPassword)
			newOK := containerAcceptsPassword(path, newPassword)
			if point.oldRequired && !oldOK {
				t.Fatal("old password stopped working before a durable replacement slot was written")
			}
			if point.newRequired && !newOK {
				t.Fatal("new password did not open after its key slot was synced")
			}
			if !oldOK && !newOK {
				t.Fatal("neither password opened the collection after the crash")
			}
		})
	}
}

func TestPasswordChangeRejectsUnauthenticatedGenerationOverflow(t *testing.T) {
	path, _ := createTestVault(t, []byte("slot generation tamper"))
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	var generation [8]byte
	for i := range generation {
		generation[i] = 0xff
	}
	if _, err := file.WriteAt(generation[:], streamV3CoreSize); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	_ = file.Close()
	if err := (Service{}).ChangePassword(path, testPassword, "replacement-password"); err == nil {
		t.Fatal("password change accepted an overflowing key-slot generation")
	}
	session, ok := requireContainerOpens(t, path, testPassword)
	if !ok {
		t.Fatal("rejecting generation overflow damaged the existing password slot")
	}
	_ = session.Close()
}

func TestCrashConsistencyCompactionPublicationBoundaries(t *testing.T) {
	root := t.TempDir()
	source, destination := filepath.Join(root, "source"), filepath.Join(root, "container")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	keep := bytes.Repeat([]byte("kept-data-"), (1<<20)/10)
	remove := bytes.Repeat([]byte("removed-data"), (1<<20)/12)
	if err := os.WriteFile(filepath.Join(source, "keep.bin"), keep, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "remove.bin"), remove, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Service{}).Create(CreateOptions{Source: source, Destination: destination, Key: testPassword}); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(destination, archiveName)
	if _, err := (Service{}).AddTag(base, testPassword, "keep-tag", []string{"keep.bin"}); err != nil {
		t.Fatal(err)
	}
	if err := (Service{}).Delete(base, testPassword, "remove.bin"); err != nil {
		t.Fatal(err)
	}
	points := []string{
		"compaction.candidate-synced",
		"compaction.before-rename",
		"compaction.after-rename",
		"compaction.directory-synced",
		"compaction.temp-cleanup",
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			runFaultSubprocess(t, "compact", point, path, "", "")
			session, ok := requireContainerOpens(t, path, testPassword)
			if !ok {
				t.Fatal("container did not reopen after interrupted atomic replacement")
			}
			items := session.Items()
			if len(items) != 1 || items[0].Name != "keep.bin" || !containsTag(items[0].Tags, "keep-tag") {
				_ = session.Close()
				t.Fatalf("live item or tag link changed after compaction crash: %+v", items)
			}
			reader, err := session.Open("keep.bin")
			if err != nil {
				_ = session.Close()
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			_ = reader.Close()
			if _, ok := findTagByName(session.Tags(), "keep-tag"); !ok {
				_ = session.Close()
				t.Fatal("compaction lost tag metadata")
			}
			_ = session.Close()
			if err != nil || !bytes.Equal(got, keep) {
				t.Fatalf("live payload changed after compaction crash: err=%v", err)
			}
			matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), compactionTempPrefix(path)+"*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("interrupted compaction left temporary files after reopen: %v", matches)
			}
		})
	}
}

func TestCrashConsistencyDEKRotationPublicationBoundaries(t *testing.T) {
	base, _ := createTestVault(t, []byte("DEK rotation boundary payload"))
	original, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{
		"rotation.candidate-synced",
		"rotation.before-rename",
		"rotation.after-rename",
		"rotation.directory-synced",
	} {
		t.Run(point, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			runFaultSubprocess(t, "rotate", point, path, "", "")
			session, ok := requireContainerOpens(t, path, testPassword)
			if !ok {
				t.Fatal("collection did not reopen after interrupted DEK rotation")
			}
			reader, err := session.Open("file.bin")
			if err != nil {
				_ = session.Close()
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			_ = reader.Close()
			_ = session.Close()
			if err != nil || !bytes.Equal(got, []byte("DEK rotation boundary payload")) {
				t.Fatalf("payload did not survive interrupted DEK rotation: err=%v", err)
			}
			matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), vaultTempPrefix(".vault-v3-key-rotation", path)+"*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("interrupted DEK rotation left candidate files after reopen: %v", matches)
			}
			if point == "rotation.candidate-synced" || point == "rotation.before-rename" {
				current, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(current, original) {
					t.Fatal("pre-publication rotation crash changed the original file")
				}
			}
		})
	}
}

func TestCrashConsistencyPVLT0002MigrationPublicationBoundaries(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "pvlt0002.vault")
	want := []byte("PVLT0002 migration boundary payload")
	header, aead, err := newStreamCipher(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "legacy.bin", Size: int64(len(want)), Hash: hashString(want)}
	if err := writeInitialStream(base, header, aead, []Entry{entry}, nil, map[string]io.Reader{entry.Name: bytes.NewReader(want)}); err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{
		"migration.v2-candidate-synced",
		"migration.v2-before-rename",
		"migration.v2-after-rename",
		"migration.v2-directory-synced",
	} {
		t.Run(point, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			runFaultSubprocess(t, "migrate-v2", point, path, "", "new-password")
			session, ok := requireContainerOpens(t, path, testPassword)
			if !ok {
				t.Fatal("last confirmed PVLT0002/PVLT0003 migration state did not reopen")
			}
			reader, err := session.Open("legacy.bin")
			if err != nil {
				_ = session.Close()
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			_ = reader.Close()
			_ = session.Close()
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("payload did not survive interrupted PVLT0002 migration: err=%v", err)
			}
			matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), vaultTempPrefix(".vault-v2-upgrade", path)+"*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("interrupted migration left candidate files after reopen: %v", matches)
			}
		})
	}
}

func TestCrashConsistencyDirectPVLT0003EnvelopeMigrationBoundaries(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "direct-v3.vault")
	want := []byte("direct-key envelope migration payload")
	salt := bytes.Repeat([]byte{0x5a}, saltSize)
	var rounds [8]byte
	putUint64(rounds[:], uint64(iterations))
	header := append([]byte(streamV3Magic), salt...)
	header = append(header, rounds[:]...)
	aead, err := streamAEAD(testPassword, salt, iterations)
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Name: "direct.bin", Size: int64(len(want)), Hash: hashString(want)}
	if err := createStreamV3Atomically(base, header, aead, []Entry{entry}, nil, map[string]io.Reader{entry.Name: bytes.NewReader(want)}); err != nil {
		t.Fatal(err)
	}
	for _, point := range []string{
		"migration.v3-wrap-candidate-synced",
		"migration.v3-wrap-before-rename",
		"migration.v3-wrap-after-rename",
		"migration.v3-wrap-directory-synced",
	} {
		t.Run(point, func(t *testing.T) {
			path := cloneFaultContainer(t, base, "container")
			runFaultSubprocess(t, "migrate-v3-wrap", point, path, "", "new-password")
			session, ok := requireContainerOpens(t, path, testPassword)
			if !ok {
				t.Fatal("last confirmed direct-key PVLT0003 state did not reopen")
			}
			reader, err := session.Open("direct.bin")
			if err != nil {
				_ = session.Close()
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			_ = reader.Close()
			_ = session.Close()
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("payload did not survive interrupted PVLT0003 envelope migration: err=%v", err)
			}
			matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), vaultTempPrefix(".vault-v3-wrap", path)+"*"))
			if err != nil {
				t.Fatal(err)
			}
			if len(matches) != 0 {
				t.Fatalf("interrupted envelope migration left candidate files after reopen: %v", matches)
			}
		})
	}
}

func putUint64(destination []byte, value uint64) {
	for index := 7; index >= 0; index-- {
		destination[index] = byte(value)
		value >>= 8
	}
}
