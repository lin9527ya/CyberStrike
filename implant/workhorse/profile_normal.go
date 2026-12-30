//go:build !ghost

package main

import (
	"context"
	"time"
)

func profilePreFlight() error { return nil }

func profileSleep(ctx context.Context, wake <-chan struct{}, d time.Duration) bool {
	return sleepCtxOrWake(ctx, wake, d)
}

// profileSleepWithGuard is the non-Ghost sleep path: the guard is sealed for
// the whole sleep and no timer-driven key rotation is performed.
func profileSleepWithGuard(ctx context.Context, wake <-chan struct{}, d time.Duration, guard *sleepGuard, ring *executedRing) bool {
	return profileSleep(ctx, wake, d)
}
