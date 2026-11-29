package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func lockRevocations(lock *os.File) error {
	var offset windows.Overlapped
	return windows.LockFileEx(windows.Handle(lock.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset)
}
