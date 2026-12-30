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
// It returns early when the task runtime signals that a task finished.
func profileSleep(ctx context.Context, wake <-chan struct{}, d time.Duration) bool {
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
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-wake:
			timer.Stop()
			return true
		case <-timer.C:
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

// profileSleepWithGuard rotates the sealed sleep-mask key at Ghost sleep
// slice boundaries (Go timer fallback outside Windows).
func profileSleepWithGuard(ctx context.Context, wake <-chan struct{}, d time.Duration, guard *sleepGuard, ring *executedRing) bool {
	if d <= 0 {
		return true
	}
	steps := 4
	if d < 4*time.Millisecond {
		steps = 1
	}
	step := d / time.Duration(steps)
	rotate := guard != nil && d >= 5*time.Second && steps > 1
	for i := 0; i < steps; i++ {
		wait := step
		if i == steps-1 {
			wait = d - step*time.Duration(steps-1)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-wake:
			timer.Stop()
			return true
		case <-timer.C:
		}
		ghostScrub()
		if rotate && i < steps-1 {
			_ = guard.Rotate(ring)
		}
	}
	return true
}
