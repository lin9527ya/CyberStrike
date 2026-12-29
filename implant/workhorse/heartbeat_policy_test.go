package main

import (
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func newPolicyTestClient() *implantClient {
	return &implantClient{
		cfg:       provision.ImplantConfig{SleepSec: 2, JitterPct: 5},
		sleepSec:  2,
		jitterPct: 5,
		epoch:     1,
	}
}

func TestApplyHeartbeatPolicySetAndClear(t *testing.T) {
	c := newPolicyTestClient()
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{
		SleepSec: 30, JitterPct: 15, WorkWindow: "  Mon-Fri  09:00-19:00  Asia/Shanghai ", LongTailPct: 100,
	}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if c.sleepSec != 30 || c.jitterPct != 15 || c.longTailPct != 100 || c.window == nil {
		t.Fatalf("applied state = sleep %d jitter %d tail %d window %v", c.sleepSec, c.jitterPct, c.longTailPct, c.window)
	}
	if c.workWindow != "Mon-Fri 09:00-19:00 Asia/Shanghai" {
		t.Fatalf("normalized window = %q", c.workWindow)
	}
	// An override without a window keeps polling unrestricted.
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{SleepSec: 10, JitterPct: 0}); err != nil {
		t.Fatalf("apply no window: %v", err)
	}
	if c.sleepSec != 10 || c.jitterPct != 0 || c.longTailPct != 0 || c.window != nil || c.workWindow != "" {
		t.Fatalf("no-window state = sleep %d jitter %d tail %d window %v raw %q", c.sleepSec, c.jitterPct, c.longTailPct, c.window, c.workWindow)
	}
	// sleep_sec == 0 clears back to the compiled-in configuration.
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{SleepSec: 30, JitterPct: 15, WorkWindow: "* 00:00-24:00 UTC", LongTailPct: 50}); err != nil {
		t.Fatalf("apply again: %v", err)
	}
	if c.longTailPct != 50 {
		t.Fatalf("tail after re-apply = %d, want 50", c.longTailPct)
	}
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if c.sleepSec != 2 || c.jitterPct != 5 || c.longTailPct != 0 || c.window != nil || c.workWindow != "" {
		t.Fatalf("cleared state = sleep %d jitter %d tail %d window %v raw %q", c.sleepSec, c.jitterPct, c.longTailPct, c.window, c.workWindow)
	}
}

func TestApplyHeartbeatPolicyRejectsInvalid(t *testing.T) {
	c := newPolicyTestClient()
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{SleepSec: 30, JitterPct: 10, LongTailPct: 25}); err != nil {
		t.Fatalf("seed apply: %v", err)
	}
	bad := []*pb.HeartbeatPolicy{
		{SleepSec: 999999},
		{SleepSec: 5, JitterPct: 200},
		{SleepSec: 5, LongTailPct: 401},
		{SleepSec: 5, WorkWindow: "Fri-Mon 09:00-10:00 UTC"},
		{SleepSec: 5, WorkWindow: "Mon 19:00-08:00 UTC"},
		{SleepSec: 5, WorkWindow: "Mon 09:00-10:00 No/Such_Zone"},
	}
	for _, p := range bad {
		if err := c.applyHeartbeatPolicy(p); err == nil {
			t.Errorf("policy %+v accepted, want error", p)
		}
	}
	// Rejected policies must not mutate the applied state.
	if c.sleepSec != 30 || c.jitterPct != 10 || c.longTailPct != 25 || c.window != nil {
		t.Fatalf("state mutated by rejected policy: sleep %d jitter %d tail %d window %v", c.sleepSec, c.jitterPct, c.longTailPct, c.window)
	}
	if err := c.applyHeartbeatPolicy(nil); err != nil {
		t.Fatalf("nil policy: %v", err)
	}
}

func TestNextIdleSleep(t *testing.T) {
	base := 7 * time.Second
	if got := nextIdleSleep(time.Now(), base, nil); got != base {
		t.Fatalf("nil window sleep = %v, want %v", got, base)
	}
	win := &pb.HeartbeatPolicy{SleepSec: 1, WorkWindow: "Mon 09:00-10:00 UTC"}
	c := newPolicyTestClient()
	if err := c.applyHeartbeatPolicy(win); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// Inside the window (Monday 09:30 UTC): the regular jittered sleep applies.
	inside := time.Date(2026, 1, 5, 9, 30, 0, 0, time.UTC)
	if got := nextIdleSleep(inside, base, c.window); got != base {
		t.Fatalf("in-window sleep = %v, want %v", got, base)
	}
	// Outside: one sleep until Monday 09:00.
	early := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	if got := nextIdleSleep(early, base, c.window); got != time.Hour {
		t.Fatalf("off-window sleep = %v, want 1h", got)
	}
	// One second before the window opens the gap floors at one second.
	almost := time.Date(2026, 1, 5, 8, 59, 59, 500_000_000, time.UTC)
	if got := nextIdleSleep(almost, base, c.window); got != time.Second {
		t.Fatalf("boundary sleep = %v, want 1s", got)
	}
}

func TestShouldRekey(t *testing.T) {
	c := newPolicyTestClient()
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	c.handshakeAt = now

	// Epoch 0 (no transport yet) never rekeys.
	c.epoch = 0
	if c.shouldRekey(now.Add(100 * time.Hour)) {
		t.Fatal("epoch 0 should not rekey")
	}
	c.epoch = 1
	// Defaults: 6h / 64 MiB.
	if c.shouldRekey(now.Add(5 * time.Hour)) {
		t.Fatal("below default age threshold triggered rekey")
	}
	if !c.shouldRekey(now.Add(6 * time.Hour)) {
		t.Fatal("default age threshold did not trigger rekey")
	}
	c.bytesSinceRekey = provision.DefaultRekeyAfterBytes
	if !c.shouldRekey(now) {
		t.Fatal("default byte threshold did not trigger rekey")
	}

	// Explicit small thresholds.
	c.cfg.RekeyAfterSec = 2
	c.cfg.RekeyAfterBytes = 100
	c.bytesSinceRekey = 0
	if c.shouldRekey(now.Add(time.Second)) {
		t.Fatal("early rekey under explicit thresholds")
	}
	if !c.shouldRekey(now.Add(2 * time.Second)) {
		t.Fatal("explicit age threshold did not trigger rekey")
	}
	c.bytesSinceRekey = 100
	if !c.shouldRekey(now) {
		t.Fatal("explicit byte threshold did not trigger rekey")
	}
}

func TestResetTransportDropsEpochButKeepsAppliedPolicy(t *testing.T) {
	c := newPolicyTestClient()
	if err := c.applyHeartbeatPolicy(&pb.HeartbeatPolicy{SleepSec: 20, JitterPct: 5, WorkWindow: "* 00:00-24:00 UTC"}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	c.sessionID, c.transportID = "sess-1", "tr-1"
	c.epoch, c.rekeyTo, c.bytesSinceRekey = 4, 5, 1234
	c.resetTransport()
	if c.sessionID != "" || c.transportID != "" || c.epoch != 0 || c.rekeyTo != 0 || c.bytesSinceRekey != 0 {
		t.Fatalf("transport state after reset: %+v", c)
	}
	if c.sleepSec != 20 || c.window == nil {
		t.Fatalf("applied policy lost on transport reset: sleep %d window %v", c.sleepSec, c.window)
	}
}

func TestJitteredSleepLongTailBounds(t *testing.T) {
	c := newPolicyTestClient()
	c.sleepSec, c.jitterPct, c.longTailPct = 2, 0, 100
	min, max := 2*time.Second, 4*time.Second
	sawExtended := false
	for i := 0; i < 500; i++ {
		d := jitteredSleep(c)
		if d < min || d > max {
			t.Fatalf("jitteredSleep = %v, want within [%v,%v]", d, min, max)
		}
		if d > min+300*time.Millisecond {
			sawExtended = true
		}
	}
	if !sawExtended {
		t.Fatal("long tail never extended the idle sleep")
	}
	c.longTailPct = 0
	if d := jitteredSleep(c); d != min {
		t.Fatalf("without tail sleep = %v, want %v", d, min)
	}
}
