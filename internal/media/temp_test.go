package media

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupStalePreviewDirectoriesRemovesOnlyAbandonedPaths(t *testing.T) {
	root := t.TempDir()
	stale := filepath.Join(root, "library-preview-abandoned")
	if err := os.Mkdir(stale, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "plaintext.pdf"), []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * staleTempDirectoryGrace)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	active, _, cleanupActive, err := createPrivateTempDirectoryAt(root, "library-preview-active-")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupActive()
	if err := os.Chtimes(active, old, old); err != nil {
		t.Fatal(err)
	}

	if err := cleanupStaleTempDirectoriesAt(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("abandoned preview directory was not removed: %v", err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Fatalf("active preview directory was removed: %v", err)
	}
}

func TestCleanupStalePreviewDirectoriesDoesNotFollowSymlinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "keep.txt")
	if err := os.WriteFile(target, []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "library-image-decode-link")
	if err := os.Symlink(filepath.Dir(target), link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := cleanupStaleTempDirectoriesAt(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("cleanup followed a preview-path symlink: %v", err)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatalf("cleanup removed a symlink entry instead of skipping it: %v", err)
	}
}
