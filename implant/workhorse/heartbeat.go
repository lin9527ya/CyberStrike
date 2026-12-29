package main

import (
	"errors"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
)

// applyHeartbeatPolicy applies a HeartbeatPolicy control message. sleep_sec
// == 0 clears the override: the implant reverts to its compiled-in
// sleep/jitter and drops the work window. Invalid values leave the current
// state untouched and return an error.
func (c *implantClient) applyHeartbeatPolicy(p *pb.HeartbeatPolicy) error {
	if p == nil {
		return nil
	}
	if p.GetSleepSec() == 0 {
		c.sleepSec = c.cfg.SleepSec
		c.jitterPct = c.cfg.JitterPct
		c.longTailPct = 0
		c.workWindow = ""
		c.window = nil
		return nil
	}
	if p.GetSleepSec() > hbpolicy.MaxSleepSec {
		return errors.New("heartbeat policy: sleep_sec out of range")
	}
	if p.GetJitterPct() > hbpolicy.MaxJitterPct {
		return errors.New("heartbeat policy: jitter_pct out of range")
	}
	if p.GetLongTailPct() > hbpolicy.MaxLongTailPct {
		return errors.New("heartbeat policy: long_tail_pct out of range")
	}
	win, err := hbpolicy.ParseWindow(p.GetWorkWindow())
	if err != nil {
		return err
	}
	c.sleepSec = p.GetSleepSec()
	c.jitterPct = p.GetJitterPct()
	c.longTailPct = p.GetLongTailPct()
	c.workWindow = strings.Join(strings.Fields(p.GetWorkWindow()), " ")
	c.window = win
	return nil
}

// nextIdleSleep returns the idle wait before the next poll: inside the work
// window (or with no window) the regular jittered base sleep; outside it a
// single wait until the next window opens (at least one second).
func nextIdleSleep(now time.Time, base time.Duration, window *hbpolicy.Window) time.Duration {
	if window == nil || window.Active(now) {
		return base
	}
	gap := window.OffWindowGap(now)
	if gap < time.Second {
		gap = time.Second
	}
	return gap
}

// shouldRekey reports whether the implant-side transport thresholds were
// reached and the poll loop should ratchet the key epoch on its own.
func (c *implantClient) shouldRekey(now time.Time) bool {
	if c.epoch == 0 {
		return false
	}
	if maxBytes := c.cfg.EffectiveRekeyAfterBytes(); maxBytes > 0 && c.bytesSinceRekey >= maxBytes {
		return true
	}
	if sec := c.cfg.EffectiveRekeyAfterSec(); sec > 0 && !c.handshakeAt.IsZero() &&
		now.Sub(c.handshakeAt) >= time.Duration(sec)*time.Second {
		return true
	}
	return false
}
