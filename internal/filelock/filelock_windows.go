//go:build windows

package filelock

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	failImmediately = 0x1
	exclusiveLock   = 0x2
	allBytes        = ^uint32(0)
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

func lock(f *os.File, exclusive, wait bool) error {
	var flags uintptr
	if exclusive {
		flags = exclusiveLock
	}
	if !wait {
		flags |= failImmediately
	}
	ol := new(syscall.Overlapped)
	r, _, err := procLockFileEx.Call(f.Fd(), flags, 0, uintptr(allBytes), uintptr(allBytes), uintptr(unsafe.Pointer(ol)))
	if r == 0 {
		return err
	}
	return nil
}

func unlock(f *os.File) error {
	ol := new(syscall.Overlapped)
	r, _, err := procUnlockFileEx.Call(f.Fd(), 0, uintptr(allBytes), uintptr(allBytes), uintptr(unsafe.Pointer(ol)))
	if r == 0 {
		return err
	}
	return nil
}
