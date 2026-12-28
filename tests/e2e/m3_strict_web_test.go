package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestM3StrictMTLSWebConsole verifies the role-certificate Web workbench
// listener in strict mTLS mode (--admin-addr -): an operator certificate can
// load /ui/ and call Connect JSON, non-operator roles inherit the gRPC
// permission matrix, plain clients are refused at the TLS layer and revoking
// the certificate invalidates the very next request.
func TestM3StrictMTLSWebConsole(t *testing.T) {
	if testing.Short() {
		t.Skip("M3 strict mTLS Web e2e skipped in -short")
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
	if err := os.WriteFile(passPath, []byte("strict-web-passphrase\n"), 0o600); err != nil {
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
		"--web-addr", "-", "--implant-addr", implantAddr1, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "strict-web-bootstrap", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(ts1) })
	waitTCP(t, adminAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "strict-web-bootstrap", "--name", "bootstrap-admin")

	opPrefix := filepath.Join(dir, "op-web")
	opOut := e.mustCtl("pki", "issue-role", "--role", "operator", "--name", "web-op",
		"--ttl", "1h", "--out-prefix", opPrefix)
	opSerial := issuedSerial(t, opOut)
	builderPrefix := filepath.Join(dir, "builder-web")
	e.mustCtl("pki", "issue-role", "--role", "builder", "--name", "web-builder",
		"--ttl", "1h", "--out-prefix", builderPrefix)
	m3Kill(ts1)

	mtlsAddr2 := "127.0.0.1:" + itoa(freePort(t))
	webMTLSAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr2 := "127.0.0.1:" + itoa(freePort(t))
	ts2 := m3StartLogged(t, teamserver, []string{
		"--data-dir", dataDir, "--admin-addr", "-", "--admin-mtls-addr", mtlsAddr2,
		"--web-addr", "-", "--web-mtls-addr", webMTLSAddr,
		"--implant-addr", implantAddr2, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "strict-web-bootstrap", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(ts2) })
	waitTCP(t, mtlsAddr2, 10*time.Second)
	waitTCP(t, webMTLSAddr, 10*time.Second)

	base := "https://" + webMTLSAddr
	opClient, opPool := mtlsHTTPClient(t, opPrefix)
	builderClient, _ := mtlsHTTPClient(t, builderPrefix)

	// Operator certificate: UI assets and Connect JSON work over mTLS.
	status, body := httpJSON(t, opClient, http.MethodGet, base+"/ui/", "")
	if status != http.StatusOK || !strings.Contains(body, "CyberStrike 操作工作台") {
		t.Fatalf("mTLS /ui/ status=%d body(truncated)=%.200s", status, body)
	}
	status, body = httpJSON(t, opClient, http.MethodGet, base+"/api/web/session", "")
	if status != http.StatusOK {
		t.Fatalf("mTLS session status=%d body=%s", status, body)
	}
	var session map[string]any
	if err := json.Unmarshal([]byte(body), &session); err != nil {
		t.Fatal(err)
	}
	if session["authenticated"] != true || session["mode"] != "mtls" ||
		session["role"] != "operator" || session["name"] != "web-op" {
		t.Fatalf("unexpected mTLS session: %v", session)
	}
	status, body = httpJSON(t, opClient, http.MethodPost,
		base+"/cyberstrike.v1.ControlService/ListSessions", "{}")
	if status != http.StatusOK {
		t.Fatalf("mTLS ListSessions status=%d body=%s", status, body)
	}

	// Builder certificate: allowed read-only RPCs succeed, operator RPCs and
	// operator-only Web endpoints are denied by the role matrix.
	status, body = httpJSON(t, builderClient, http.MethodPost,
		base+"/cyberstrike.v1.ControlService/GetServerInfo", "{}")
	if status != http.StatusOK {
		t.Fatalf("builder GetServerInfo status=%d body=%s", status, body)
	}
	status, body = httpJSON(t, builderClient, http.MethodPost,
		base+"/cyberstrike.v1.ControlService/ListSessions", "{}")
	if status != http.StatusForbidden || !strings.Contains(body, "permission_denied") {
		t.Fatalf("builder ListSessions status=%d body=%s, want 403 permission_denied", status, body)
	}
	status, _ = httpJSON(t, builderClient, http.MethodGet, base+"/api/web/build/info", "")
	if status != http.StatusForbidden {
		t.Fatalf("builder build info status=%d, want 403", status)
	}

	// A client without a role certificate cannot complete the TLS handshake.
	plain := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: opPool}},
	}
	if resp, err := plain.Get(base + "/ui/"); err == nil {
		resp.Body.Close()
		t.Fatal("plain TLS client without a role certificate reached the Web console")
	}

	// Revoking the serial invalidates the next request on a fresh connection.
	opXDG := filepath.Join(dir, "xdg-op")
	out, err := m3RunCtlXDG(e, opXDG, "login", "--server", mtlsAddr2,
		"--cert", opPrefix+".crt", "--key", opPrefix+".key", "--ca", opPrefix+"-ca.crt", "--name", "web-op")
	if err != nil || !strings.Contains(out, "(mTLS)") {
		t.Fatalf("mTLS operator login failed: err=%v out=%s", err, out)
	}
	if out, err := m3RunCtlXDG(e, opXDG, "pki", "revoke", opSerial); err != nil {
		t.Fatalf("pki revoke failed: err=%v out=%s", err, out)
	}
	status, body = httpJSON(t, opClient, http.MethodPost,
		base+"/cyberstrike.v1.ControlService/ListSessions", "{}")
	if status != http.StatusUnauthorized || !strings.Contains(body, "revoked") {
		t.Fatalf("revoked certificate status=%d body=%s, want 401 revoked", status, body)
	}
}

func issuedSerial(t *testing.T, out string) string {
	t.Helper()
	fields := strings.Fields(out)
	if len(fields) < 2 || fields[0] != "certificate" {
		t.Fatalf("unexpected pki issue-role output:\n%s", out)
	}
	return fields[1]
}

func mtlsHTTPClient(t *testing.T, prefix string) (*http.Client, *x509.CertPool) {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(prefix+".crt", prefix+".key")
	if err != nil {
		t.Fatalf("load client certificate: %v", err)
	}
	caPEM, err := os.ReadFile(prefix + "-ca.crt")
	if err != nil {
		t.Fatalf("read control CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load control CA PEM")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: pool, Certificates: []tls.Certificate{cert},
		}},
	}, pool
}

func httpJSON(t *testing.T, client *http.Client, method, url, body string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(raw)
}
