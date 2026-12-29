//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procVirtualProtect = kernel32.NewProc("VirtualProtect")
	procVirtualLock    = kernel32.NewProc("VirtualLock")
	procVirtualUnlock  = kernel32.NewProc("VirtualUnlock")
)

func zeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

// protectSensitiveBytes pins buf in the process working set (best effort via
// VirtualLock), makes its pages explicitly writable via VirtualProtect, and
// returns a release function that zeros the buffer, unlocks it and restores
// the previous page protection. The signature matches stealth_other.go so the
// sleep-mask key lifecycle is identical on every platform.
func protectSensitiveBytes(buf []byte) func() {
	if len(buf) == 0 {
		return func() {}
	}
	addr := uintptr(unsafe.Pointer(&buf[0]))
	size := uintptr(len(buf))
	var oldProtect uintptr
	_, _, _ = procVirtualProtect.Call(addr, size, uintptr(syscall.PAGE_READWRITE), uintptr(unsafe.Pointer(&oldProtect)))
	_, _, _ = procVirtualLock.Call(addr, size)
	return func() {
		zeroBytes(buf)
		_, _, _ = procVirtualUnlock.Call(addr, size)
		if oldProtect != 0 {
			var prev uintptr
			_, _, _ = procVirtualProtect.Call(addr, size, oldProtect, uintptr(unsafe.Pointer(&prev)))
		}
	}
}
