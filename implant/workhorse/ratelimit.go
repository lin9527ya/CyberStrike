package main

import (
	"math"
	"sync"
	"time"
)

// byteLimiter is a small token bucket pacing chunked Blob/OOB uploads. The
// zero/nil limiter is unlimited. All methods are safe for concurrent use.
type byteLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	last       time.Time
	now        func() time.Time
}

// newByteLimiter creates a byte per second bucket for kbps KiB/s. burst is
// usually one chunk so a low limit drains one chunk immediately and then
// paces the next chunk smoothly.
func newByteLimiter(kbps uint32, burst int, now func() time.Time) *byteLimiter {
	if kbps == 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	if burst <= 0 {
		burst = blobChunkSize
	}
	l := &byteLimiter{
		ratePerSec: float64(kbps) * 1024,
		burst:      float64(burst),
		tokens:     float64(burst),
		now:        now,
	}
	l.last = now()
	return l
}

// Allow reports whether n bytes may be sent now, consuming tokens on success.
func (l *byteLimiter) Allow(n int64) bool {
	if l == nil || l.ratePerSec <= 0 {
		return true
	}
	if n < 0 {
		n = 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens = math.Min(l.burst, l.tokens+elapsed*l.ratePerSec)
		l.last = now
	}
	if float64(n) > l.tokens {
		return false
	}
	l.tokens -= float64(n)
	return true
}

// taskStartLimiter paces how many tasks the worker pool may start per
// minute. perMin == 0 disables pacing (unlimited). Burst is one task so the
// first task starts immediately and subsequent starts are evenly spaced.
type taskStartLimiter struct {
	perMin int
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newTaskStartLimiter() *taskStartLimiter {
	return &taskStartLimiter{tokens: 1, now: time.Now}
}

func (l *taskStartLimiter) set(perMin int) {
	if perMin < 0 {
		perMin = 0
	}
	if l.now == nil {
		l.now = time.Now
	}
	l.perMin = perMin
	l.tokens = 1
	l.last = l.now()
}

// allow consumes one start token or returns how long until the next token is
// available.
func (l *taskStartLimiter) allow(now time.Time) (bool, time.Duration) {
	if l == nil || l.perMin <= 0 {
		return true, 0
	}
	if l.now == nil {
		l.now = time.Now
	}
	if l.last.IsZero() {
		l.last = now
	}
	rate := float64(l.perMin) / 60.0
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens = math.Min(1, l.tokens+elapsed*rate)
		l.last = now
	}
	if l.tokens >= 1-1e-9 {
		l.tokens -= 1
		if l.tokens < 0 {
			l.tokens = 0
		}
		return true, 0
	}
	waitSec := (1 - l.tokens) / rate
	if waitSec < 0.01 {
		waitSec = 0.01
	}
	return false, time.Duration(waitSec * float64(time.Second))
}
