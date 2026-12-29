//go:build windows

package main

import (
	"syscall"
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
