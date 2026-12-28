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
