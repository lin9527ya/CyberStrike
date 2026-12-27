//go:build !ghost

package main

import (
	"context"
	"time"
)

func profilePreFlight() error { return nil }

func profileSleep(ctx context.Context, d time.Duration) bool { return sleepCtx(ctx, d) }
