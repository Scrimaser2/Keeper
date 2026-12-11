//go:build windows

package vault

import (
	"os"

	"golang.org/x/sys/windows"
)

func allocatedFileBytes(os.FileInfo) (int64, bool) { return 0, false }

func availableDiskBytes(path string) (int64, bool, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, false, err
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(name, &available, &total, &free); err != nil {
		return 0, false, err
	}
	if available > uint64(^uint64(0)>>1) {
		return int64(^uint64(0) >> 1), true, nil
	}
	return int64(available), true, nil
}

// Windows does not expose a portable directory fsync operation through the
// standard library. The candidate file itself is flushed before replacement.
func syncDirectory(string) error { return nil }
