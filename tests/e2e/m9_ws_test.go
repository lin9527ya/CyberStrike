//go:build linux

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM9WebSocketCarrier verifies the direct RFC6455 carrier end to end: the
// implant enrolls with a ws:// server URL, connects over /v1/ws, stays ONLINE
// with the same session across a server-triggered transport rekey, and
// executes a capability on the rekeyed WebSocket transport.
func TestM9WebSocketCarrier(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 transport e2e skipped in -short")
	}
	e, sessionID := m9StartEnvWith(t, "m9-ws", []string{"--transport-rekey-age", "4s"}, nil, func(e *e2eEnv) []string {
		return []string{"--server-url", "ws://" + e.implantAddr}
	})

	cfgPath := filepath.Join(e.dir, "implant.json")
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read implant config: %v", err)
	}
	if !strings.Contains(string(cfgBytes), "ws://"+e.implantAddr) {
		t.Fatalf("implant config does not embed ws:// server URL: %s", cfgBytes)
	}

	initial := m9ReadSession(t, e, sessionID)
	if initial.keyEpoch != 1 {
		t.Fatalf("initial key epoch over ws = %d, want 1", initial.keyEpoch)
	}
	if initial.state != "ONLINE" {
		t.Fatalf("session not ONLINE over ws: %+v", initial)
	}

	deadline := time.Now().Add(25 * time.Second)
	var rekeyed m9SessionRow
	for {
		rekeyed = m9ReadSession(t, e, sessionID)
		if rekeyed.keyEpoch >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ws rekey did not happen; session row %+v", rekeyed)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if rekeyed.state != "ONLINE" {
		t.Fatalf("session not ONLINE after ws rekey: %+v", rekeyed)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("ws rekey created extra sessions: count=%d", n)
	}
	if n := m9OnlineEvents(t, e, sessionID); n != 1 {
		t.Fatalf("session.online events after ws rekey = %d, want 1", n)
	}
	logBytes, _ := os.ReadFile(e.whLog)
	if !strings.Contains(string(logBytes), "transport rekeyed") {
		t.Fatalf("workhorse log has no ws rekey entry:\n%s", logBytes)
	}
	m9RunWhoami(t, e, sessionID)
}
