//go:build !windows

package vault

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func allocatedFileBytes(info os.FileInfo) (int64, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Blocks < 0 || stat.Blocks > int64(^uint64(0)>>1)/512 {
		return 0, false
	}
	return stat.Blocks * 512, true
}

func availableDiskBytes(path string) (int64, bool, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, false, err
	}
	blockSize := uint64(stat.Bsize)
	blocks := stat.Bavail
	if blockSize != 0 && blocks > ^uint64(0)/blockSize {
		return int64(^uint64(0) >> 1), true, nil
	}
	available := blocks * blockSize
	if available > uint64(^uint64(0)>>1) {
		return int64(^uint64(0) >> 1), true, nil
	}
	return int64(available), true, nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
