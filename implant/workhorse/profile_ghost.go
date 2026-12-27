//go:build ghost && !windows

package main

import (
	"context"
	"time"
)

// profilePreFlight is the Ghost environment gate. Non-Windows hosts have no
// native Windows anti-analysis surface; this remains a no-op.
func profilePreFlight() error { return nil }

// profileSleep divides the idle interval into smaller slices (Ghost is a
// single-threaded sleeper and wakes briefly between slices for heap hygiene).
func profileSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	steps := 4
	if d < 4*time.Millisecond {
		steps = 1
	}
	step := d / time.Duration(steps)
	for i := 0; i < steps; i++ {
		wait := step
		if i == steps-1 {
			wait = d - step*time.Duration(steps-1)
		}
		if !sleepCtx(ctx, wait) {
			return false
		}
		ghostScrub()
	}
	return true
}

var ghostScratch [256]byte

func ghostScrub() {
	for i := range ghostScratch {
		ghostScratch[i] = byte(i) ^ byte(i*31+7)
	}
	clear(ghostScratch[:])
}
