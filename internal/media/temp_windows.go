//go:build windows

package media

import (
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

func acquireTempLease(path string, nonblocking bool) (*os.File, func(), bool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, nil, false, err
	}
	var overlapped windows.Overlapped
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if nonblocking {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	if err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &overlapped); err != nil {
		_ = file.Close()
		if nonblocking && err == windows.ERROR_LOCK_VIOLATION {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	release := func() { _ = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped) }
	return file, release, true, nil
}

func ownedByCurrentUser(os.FileInfo) bool { return true }

// Go does not support ExtraFiles on Windows; the native macOS viewer is not
// available on this platform. The parent still holds the lease while active.
func inheritTempLease(*exec.Cmd, *os.File) {}
