//go:build linux

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM9EdgeWebSocketCarrier verifies the shaped edge WebSocket carrier end
// to end: a payload built with --edge-url and --edge-transport ws embeds the
// listener's L1 shaping profile, upgrades through the edge gateway on a GET
// profile path, exchanges shaped /v1/ws action frames over the edge backhaul,
// and executes a capability over the resulting session.
func TestM9EdgeWebSocketCarrier(t *testing.T) {
	if testing.Short() {
		t.Skip("M9 edge WS e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tsExe := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	ctlExe := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	edgeExe := buildBinary(t, root, binDir, "./edge/gateway", "edge")

	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		tsLog: filepath.Join(dir, "teamserver.log"),
		teamserver: tsExe, c2ctl: ctlExe,
		adminAddr: "127.0.0.1:" + itoa(freePort(t)),
		implantAddr: "127.0.0.1:" + itoa(freePort(t)),
	}
	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range procs {
			m3Kill(p)
		}
		e.stopTeamserver()
		if t.Failed() {
			for _, f := range []string{e.tsLog, e.whLog, filepath.Join(dir, "edge.log")} {
				if f == "" {
					continue
				}
				if b, err := os.ReadFile(f); err == nil {
					t.Logf("log %s:\n%s", f, b)
				}
			}
		}
	})
	e.startTeamserver()
	e.login()

	listenerArgs := []string{"listener", "create", "--name", "m9-edge-ws", "--url", "http://" + e.implantAddr, "--vrf", "vrf-m9-edge-ws"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerID := strings.Fields(e.mustCtl(listenerArgs...))[1]

	// The profile must admit GET on the public path because the implant
	// performs an RFC6455 upgrade there. The action framing lives inside the
	// shaped WebSocket message bodies.
	profileSpec := fmt.Sprintf(`{
  "hosts": ["127.0.0.1"],
  "methods": ["GET"],
  "paths": ["/v2/ingest/events"],
  "gate": {"token_in": "header", "token_header": "X-Request-Trace", "token_prefix": "tr-", "window_sec": 120, "skew_slices": 1},
  "upstream": {
    "encoding": "base64url_nopad", "content_type": "application/json",
    "payload_field": "meta", "timestamp_field": "ts", "chaff_field": "pad",
    "extra_fields": {"app": "desktop-sync"}
  },
  "downstream": {
    "status_code": 200, "content_type": "application/json; charset=utf-8",
    "encoding": "base64url_nopad", "payload_field": "cursor", "chaff_field": "diag",
    "extra_fields": {"ok": true}
  },
  "chaff": {"min_bytes": 8, "max_bytes": 24, "alphabet": "alnum_lower"}
}`)
	profilePath := filepath.Join(dir, "profile-ws.json")
	if err := os.WriteFile(profilePath, []byte(profileSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustCtl("profile", "publish", "--listener", listenerID, "--id", "edge-ws-sync", "--version", "1", "--file", profilePath)

	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "decoy-upstream")
	}))
	defer decoy.Close()

	edgeListen := "127.0.0.1:" + itoa(freePort(t))
	edgeCfg := filepath.Join(dir, "edge.json")
	edgeLog := filepath.Join(dir, "edge.log")
	e.mustCtl("edge", "create", "--name", "m9-edge-ws", "--listen", edgeListen, "--out", edgeCfg, "--decoy-url", decoy.URL)
	edgeCmd := m3StartLogged(t, edgeExe, []string{"--config", edgeCfg}, edgeLog)
	procs = append(procs, edgeCmd)
	waitTCP(t, edgeListen, 10*time.Second)
	m3WaitLogCount(t, edgeLog, "edge profiles updated", 1, 10*time.Second)

	killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	payloadPath := filepath.Join(dir, "payload-edge-ws")
	buildOut := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", payloadPath, "--source", root,
		"--edge-url", "https://"+edgeListen, "--edge-transport", "ws",
		"--sleep", "1", "--jitter", "10", "--kill-date", killDate)
	parseBuildOutput(t, buildOut)

	e.whLog = filepath.Join(dir, "payload.log")
	payloadCmd := m3StartLogged(t, payloadPath, nil, e.whLog)
	procs = append(procs, payloadCmd)
	sessionID := e.waitForNewSession()
	if row := m9ReadSession(t, e, sessionID); row.state != "ONLINE" || row.keyEpoch != 1 {
		t.Fatalf("edge ws session row = %+v", row)
	}
	if n := m9CountSessions(t, e); n != 1 {
		t.Fatalf("edge ws sessions = %d, want 1", n)
	}
	m3RunOK(t, e, sessionID, "linux.whoami")
}

