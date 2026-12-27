//go:build linux

// Package harden contains small process-level hardening helpers used by
// long-lived secret-holding binaries.
package harden

import (
	"syscall"
)

// DisableCoreDumps sets RLIMIT_CORE to zero so Go heap/stack or locked key
// pages can never be written to a crash dump file.
func DisableCoreDumps() error {
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}
