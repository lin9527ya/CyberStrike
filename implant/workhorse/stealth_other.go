//go:build !windows

package main

// protectSensitiveBytes zeros transient key buffers when the stealth guard
// scope ends. Linux keeps text pages permanently RX to avoid mprotect storms.
func protectSensitiveBytes(buf []byte) func() {
	return func() {
		zeroBytes(buf)
	}
}

func zeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}
