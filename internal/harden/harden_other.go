//go:build !linux

package harden

// DisableCoreDumps is a no-op on platforms without Linux RLIMIT_CORE.
func DisableCoreDumps() error { return nil }
