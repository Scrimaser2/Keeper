//go:build !windows

package media

import (
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func acquireTempLease(path string, nonblocking bool) (*os.File, func(), bool, error) {
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, nil, false, err
	}
	file := os.NewFile(uintptr(fd), path)
	flags := unix.LOCK_EX
	if nonblocking {
		flags |= unix.LOCK_NB
	}
	if err := unix.Flock(fd, flags); err != nil {
		_ = file.Close()
		if nonblocking && (err == unix.EWOULDBLOCK || err == unix.EAGAIN) {
			return nil, nil, false, nil
		}
		return nil, nil, false, err
	}
	release := func() { _ = unix.Flock(fd, unix.LOCK_UN) }
	return file, release, true, nil
}

func ownedByCurrentUser(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func inheritTempLease(command *exec.Cmd, lease *os.File) {
	command.ExtraFiles = append(command.ExtraFiles, lease)
}
