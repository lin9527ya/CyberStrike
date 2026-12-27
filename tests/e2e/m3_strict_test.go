package e2e

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM3StrictMTLSOnly verifies the hardened control-plane mode where the
// legacy token-authenticated gRPC listener is disabled: an operator boots
// once to issue an mTLS role certificate, then restarts with --admin-addr -
// and can only manage the server with that certificate. Legacy token login
// (including the Web console Login RPC) is rejected.
func TestM3StrictMTLSOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("M3 strict mTLS e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")

	dataDir := filepath.Join(dir, "data")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("strict-mtls-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr1 := "127.0.0.1:" + itoa(freePort(t))
	implantAddr1 := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: dataDir, xdg: filepath.Join(dir, "xdg-bootstrap"),
		teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr1, tsLog: tsLog,
	}
	ts1 := m3StartLogged(t, teamserver, []string{
		"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr1,
		"--web-addr", "127.0.0.1:0", "--implant-addr", implantAddr1, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "strict-bootstrap-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(ts1) })
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, mtlsAddr1, 10*time.Second)
	waitTCP(t, implantAddr1, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "strict-bootstrap-token", "--name", "bootstrap-admin")
	opPrefix := filepath.Join(dir, "op-strict")
	e.mustCtl("pki", "issue-role", "--role", "operator", "--name", "strict-op",
		"--ttl", "1h", "--out-prefix", opPrefix)
	for _, suffix := range []string{".crt", ".key", "-ca.crt"} {
		if _, err := os.Stat(opPrefix + suffix); err != nil {
			t.Fatalf("missing issued certificate file %s: %v", opPrefix+suffix, err)
		}
	}
	m3Kill(ts1)

	mtlsAddr2 := "127.0.0.1:" + itoa(freePort(t))
	webAddr2 := "127.0.0.1:" + itoa(freePort(t))
	implantAddr2 := "127.0.0.1:" + itoa(freePort(t))
	ts2 := m3StartLogged(t, teamserver, []string{
		"--data-dir", dataDir, "--admin-addr", "-", "--admin-mtls-addr", mtlsAddr2,
		"--web-addr", webAddr2, "--implant-addr", implantAddr2, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "strict-bootstrap-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(ts2) })
	waitTCP(t, mtlsAddr2, 10*time.Second)
	waitTCP(t, webAddr2, 10*time.Second)
	waitTCP(t, implantAddr2, 10*time.Second)

	// The legacy token admin listener must not be bound after restart.
	if conn, err := net.DialTimeout("tcp", adminAddr, 400*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("legacy admin port %s is still listening in strict mTLS mode", adminAddr)
	}

	// Web console token login must be rejected; no bearer token is minted.
	req, err := http.NewRequest(http.MethodPost,
		"http://"+webAddr2+"/cyberstrike.v1.ControlService/Login",
		strings.NewReader(`{"token":"strict-bootstrap-token","clientName":"web"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("web Login request: %v", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK || !strings.Contains(string(body), "legacy token login disabled") {
		t.Fatalf("web token login not rejected in strict mode: status=%d body=%s", resp.StatusCode, body)
	}

	// The previously issued operator certificate still works over mTLS only.
	opXDG := filepath.Join(dir, "xdg-op")
	out, err := m3RunCtlXDG(e, opXDG, "login", "--server", mtlsAddr2,
		"--cert", opPrefix+".crt", "--key", opPrefix+".key", "--ca", opPrefix+"-ca.crt", "--name", "strict-op")
	if err != nil || !strings.Contains(out, "(mTLS)") {
		t.Fatalf("mTLS operator login failed: err=%v out=%s", err, out)
	}
	if out, err := m3RunCtlXDG(e, opXDG, "listener", "list"); err != nil || !strings.Contains(out, "URL") {
		t.Fatalf("mTLS operator listener list failed: err=%v out=%s", err, out)
	}

	// Disabling both control-plane listeners must fail closed at startup.
	badDir := filepath.Join(dir, "no-control-data")
	cmd := exec.Command(teamserver, "--data-dir", badDir, "--admin-addr", "-", "--admin-mtls-addr", "-",
		"--web-addr", "-", "--implant-addr", "127.0.0.1:0", "--edge-addr", "127.0.0.1:0")
	outBytes, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("teamserver started with both control-plane listeners disabled")
	}
	if !strings.Contains(string(outBytes), "at least one control-plane listener") {
		t.Fatalf("unexpected dual-disable error:\n%s", outBytes)
	}
}
