package media

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const staleTempDirectoryGrace = time.Minute

var previewDirectoryPrefixes = []string{"library-preview-", "library-image-decode-"}

func createPrivateTempDirectory(prefix string) (string, *os.File, func(), error) {
	return createPrivateTempDirectoryAt(os.TempDir(), prefix)
}

func createPrivateTempDirectoryAt(root, prefix string) (string, *os.File, func(), error) {
	directory, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", nil, nil, err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		_ = os.RemoveAll(directory)
		return "", nil, nil, err
	}
	leasePath := filepath.Join(directory, ".session.lock")
	lease, release, acquired, err := acquireTempLease(leasePath, false)
	if err != nil || !acquired {
		_ = os.RemoveAll(directory)
		if err != nil {
			return "", nil, nil, err
		}
		return "", nil, nil, fmt.Errorf("could not acquire temporary-directory lease")
	}
	cleanup := func() {
		release()
		_ = lease.Close()
		_ = os.RemoveAll(directory)
	}
	return directory, lease, cleanup, nil
}

// CleanupStaleTempDirectories removes abandoned plaintext preview directories.
// A per-directory lease inherited by the native viewer prevents another Keeper
// process from deleting files that a live viewer is still using.
func CleanupStaleTempDirectories() error {
	return cleanupStaleTempDirectoriesAt(os.TempDir())
}

func cleanupStaleTempDirectoriesAt(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !hasPreviewDirectoryPrefix(name) {
			continue
		}
		directory := filepath.Join(root, name)
		info, err := os.Lstat(directory)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || !ownedByCurrentUser(info) || time.Since(info.ModTime()) < staleTempDirectoryGrace {
			continue
		}
		leasePath := filepath.Join(directory, ".session.lock")
		leaseInfo, err := os.Lstat(leasePath)
		if os.IsNotExist(err) {
			if err := os.RemoveAll(directory); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !leaseInfo.Mode().IsRegular() {
			continue
		}
		lease, release, acquired, err := acquireTempLease(leasePath, true)
		if err != nil {
			continue
		}
		if !acquired {
			continue
		}
		release()
		_ = lease.Close()
		if err := os.RemoveAll(directory); err != nil {
			return err
		}
	}
	return nil
}

func hasPreviewDirectoryPrefix(name string) bool {
	for _, prefix := range previewDirectoryPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
