package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func m3ProfileSpec(chaffMin, chaffMax int) []byte {
	return []byte(fmt.Sprintf(`{
  "hosts": ["127.0.0.1", "metrics.cdn-edge-example.com"],
  "methods": ["POST"],
  "paths": ["/v2/ingest/events"],
  "gate": {"token_in": "header", "token_header": "X-Request-Trace", "token_prefix": "tr-", "window_sec": 120, "skew_slices": 1},
  "upstream": {
    "encoding": "base64url_nopad", "content_type": "application/json",
    "payload_field": "meta", "timestamp_field": "ts", "chaff_field": "pad",
    "extra_fields": {"app": "desktop-sync"},
    "passthrough_headers": ["X-CS-Transport"]
  },
  "downstream": {
    "status_code": 200, "content_type": "application/json; charset=utf-8",
    "encoding": "base64url_nopad", "payload_field": "cursor", "chaff_field": "diag",
    "extra_fields": {"ok": true}
  },
  "chaff": {"min_bytes": %d, "max_bytes": %d, "alphabet": "alnum_lower"}
}`, chaffMin, chaffMax))
}

func m3StartLogged(t *testing.T, exe string, args []string, logPath string) *exec.Cmd {
	t.Helper()
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open log %s: %v", logPath, err)
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", exe, err)
	}
	return cmd
}

func m3Kill(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
}

func m3WaitLogCount(t *testing.T, path, substr string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil && strings.Count(string(raw), substr) >= want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	raw, _ := os.ReadFile(path)
	t.Fatalf("log %s did not contain %q %d times; log:\n%s", path, substr, want, raw)
}

func m3SessionOnline(e *e2eEnv, sessionID string) bool {
	out, err := e.ctl("sessions", "ls")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == sessionID && fields[1] == "ONLINE" {
			return true
		}
	}
	return false
}

func m3RunOK(t *testing.T, e *e2eEnv, sessionID, capability string, extra ...string) string {
	t.Helper()
	args := append([]string{"run", sessionID, capability}, extra...)
	args = append(args, "--wait", "--timeout", "30s")
	out := e.mustCtl(args...)
	if !strings.Contains(out, "COMMITTED") {
		t.Fatalf("%s on %s did not commit:\n%s", capability, sessionID, out)
	}
	return out
}

func TestM3EdgeEnvelopeLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("M3 edge e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	edgeBin := buildBinary(t, root, binDir, "./edge/gateway", "edge")

	dataDir := filepath.Join(dir, "data")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m3-correct-horse-battery-staple\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	// M7 hardening: irreversible envelope shredding requires a second typed
	// phrase plus an Ed25519 hardware-key assertion verified by Teamserver.
	shredKey, err := pki.GenerateColdRoot()
	if err != nil {
		t.Fatal(err)
	}
	shredPrivPath := filepath.Join(dir, "shred-hardware-key.pem")
	shredPubPath := filepath.Join(dir, "shred-hardware-pub.pem")
	if err := shredKey.Save(shredPrivPath); err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(shredKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shredPubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	tsBaseArgs := []string{
		"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", "127.0.0.1:0", "--web-addr", "127.0.0.1:0",
		"--implant-addr", implantAddr,
		"--edge-addr", "127.0.0.1:0", "--operator-token", "m3-operator-token",
		"--passphrase-file", passPath, "--shred-pubkey", shredPubPath,
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: dataDir, xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr,
		tsLog: tsLog,
	}
	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range procs {
			m3Kill(p)
		}
		if e.tsCmd != nil {
			m3Kill(e.tsCmd)
		}
	})
	e.tsCmd = m3StartLogged(t, teamserver, tsBaseArgs, tsLog)
	procs = append(procs, e.tsCmd)
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, implantAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "m3-operator-token", "--name", "m3")

	// A local decoy upstream proves all rejected probes share one benign path.
	var decoyHits atomic.Uint64
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoyHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("decoy-upstream"))
	}))
	defer decoy.Close()

	// Listener with an explicit RoE scope.
	listenerArgs := []string{"listener", "create", "--name", "m3lab", "--url", "http://" + implantAddr,
		"--vrf", "vrf-m3"}
	for _, scope := range testScopes() {
		listenerArgs = append(listenerArgs, "--scope", scope)
	}
	listenerOut := e.mustCtl(listenerArgs...)
	listenerFields := strings.Fields(strings.Split(listenerOut, "\n")[0])
	if len(listenerFields) < 2 || listenerFields[0] != "listener" {
		t.Fatalf("unexpected listener output: %q", listenerOut)
	}
	listenerID := listenerFields[1]

	// Publish shaping profile v1.
	profile1Path := filepath.Join(dir, "profile-v1.json")
	if err := os.WriteFile(profile1Path, m3ProfileSpec(8, 24), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustCtl("profile", "publish", "--listener", listenerID, "--id", "saas-telemetry",
		"--version", "1", "--file", profile1Path)

	// Helpers to create and start edge processes.
	edgeLogs := map[string]string{}
	edgeCfgs := map[string]string{}
	edgeCmds := map[string]*exec.Cmd{}
	edgeListen := map[string]string{}
	createAndStartEdge := func(name, listen string) string {
		t.Helper()
		cfgPath := filepath.Join(dir, "edge-"+name+".json")
		logPath := filepath.Join(dir, "edge-"+name+".log")
		out := e.mustCtl("edge", "create", "--name", name, "--listen", listen,
			"--out", cfgPath, "--decoy-url", decoy.URL)
		fields := strings.Fields(strings.Split(out, "\n")[0])
		if len(fields) < 2 || fields[0] != "edge" {
			t.Fatalf("unexpected edge create output: %q", out)
		}
		edgeID := fields[1]
		edgeLogs[name] = logPath
		edgeCfgs[name] = cfgPath
		edgeListen[name] = listen
		cmd := m3StartLogged(t, edgeBin, []string{"--config", cfgPath}, logPath)
		procs = append(procs, cmd)
		edgeCmds[name] = cmd
		waitTCP(t, listen, 10*time.Second)
		m3WaitLogCount(t, logPath, "edge profiles updated", 1, 10*time.Second)
		return edgeID
	}

	primaryListen := "127.0.0.1:" + itoa(freePort(t))
	backupListen := "127.0.0.1:" + itoa(freePort(t))
	primaryID := createAndStartEdge("primary", primaryListen)
	_ = primaryID
	_ = createAndStartEdge("backup", backupListen)

	// Invalid probes must all reach the decoy proxy.
	insecureClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	probe := func(host, path, token string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://"+primaryListen+path,
			strings.NewReader(`{"meta":"not-valid-ciphertext","pad":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-Trace", token)
		resp, err := insecureClient.Do(req)
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "decoy-upstream" {
			t.Fatalf("probe %s%s not decoyed: %d %q", host, path, resp.StatusCode, body)
		}
		return string(body)
	}
	probe("127.0.0.1", "/v2/ingest/events", "tr-invalid-token")
	probe("evil.example", "/v2/ingest/events", "tr-invalid-token")
	if decoyHits.Load() < 2 {
		t.Fatalf("decoy upstream hits=%d", decoyHits.Load())
	}

	// Build and start payload v1 using primary (priority 0) and backup (priority 1).
	killDate := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
	buildEdgePayload := func(outPath string) string {
		t.Helper()
		buildOut := e.mustCtl("build", "--implant-lang", "go", "--listener", listenerID, "--out", outPath, "--source", root,
			"--edge-url", "https://"+primaryListen, "--edge-url", "https://"+backupListen,
			"--sleep", "1", "--jitter", "10", "--kill-date", killDate)
		payloadID, _ := parseBuildOutput(t, buildOut)
		return payloadID
	}
	payload1 := filepath.Join(dir, "payload-v1")
	_ = buildEdgePayload(payload1)
	payload1Log := filepath.Join(dir, "payload-v1.log")
	p1Cmd := m3StartLogged(t, payload1, nil, payload1Log)
	procs = append(procs, p1Cmd)
	session1 := e.waitForNewSession()
	m3RunOK(t, e, session1, "linux.whoami")
	if !m3SessionOnline(e, session1) {
		t.Fatalf("session1 %s not online after edge check-in", session1)
	}

	// Hot reload: publish v2 on the same path while v1 keeps working.
	profile2Path := filepath.Join(dir, "profile-v2.json")
	if err := os.WriteFile(profile2Path, m3ProfileSpec(32, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustCtl("profile", "publish", "--listener", listenerID, "--id", "saas-telemetry",
		"--version", "2", "--file", profile2Path)
	m3WaitLogCount(t, edgeLogs["primary"], "edge profiles updated", 2, 10*time.Second)
	m3WaitLogCount(t, edgeLogs["backup"], "edge profiles updated", 2, 10*time.Second)

	// v1 session keeps working after v2 is mounted alongside v1.
	m3RunOK(t, e, session1, "linux.hostname")

	// A newly built payload selects v2 while both versions coexist.
	payload2 := filepath.Join(dir, "payload-v2")
	_ = buildEdgePayload(payload2)
	payload2Log := filepath.Join(dir, "payload-v2.log")
	p2Cmd := m3StartLogged(t, payload2, nil, payload2Log)
	procs = append(procs, p2Cmd)
	session2 := e.waitForNewSession(session1)
	m3RunOK(t, e, session2, "linux.whoami")
	if session2 == session1 {
		t.Fatal("v2 payload reused v1 session")
	}

	// Kill primary: both existing sessions transparently fail over to backup
	// over the same Noise_IK transport and keep their session IDs.
	m3Kill(edgeCmds["primary"])
	edgeCmds["primary"] = nil
	m3RunOK(t, e, session1, "linux.whoami")
	m3RunOK(t, e, session2, "linux.hostname")
	if !m3SessionOnline(e, session1) || !m3SessionOnline(e, session2) {
		t.Fatal("sessions offline after primary edge loss")
	}

	// Planned rotation via UpdateEndpoints: start a new edge, point the
	// listener at [backup, rotated], wait for both payloads to apply it, then
	// kill backup and verify migration to rotated.
	rotatedListen := "127.0.0.1:" + itoa(freePort(t))
	rotatedID := createAndStartEdge("rotated", rotatedListen)
	e.mustCtl("listener", "endpoints", listenerID,
		"--url", "https://"+backupListen, "--url", "https://"+rotatedListen, "--transport", "edge")
	m3WaitLogCount(t, payload1Log, "endpoints updated", 1, 15*time.Second)
	m3WaitLogCount(t, payload2Log, "endpoints updated", 1, 15*time.Second)
	m3Kill(edgeCmds["backup"])
	edgeCmds["backup"] = nil
	m3RunOK(t, e, session1, "linux.whoami")
	m3RunOK(t, e, session2, "linux.whoami")

	// Revoke the rotated edge: its active backhaul must be cut immediately and
	// the edge must report revocation. Restarting backup restores service.
	backupEstablishedBefore := strings.Count(mustRead(t, edgeLogs["backup"]), "edge backhaul established")
	e.mustCtl("edge", "revoke", rotatedID)
	m3WaitLogCount(t, edgeLogs["rotated"], "edge revoked by teamserver", 1, 5*time.Second)
	edgeList := e.mustCtl("edge", "list")
	foundRevoked := false
	for _, line := range strings.Split(edgeList, "\n") {
		if strings.Contains(line, rotatedID) && strings.Contains(line, "REVOKED") {
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("rotated edge not REVOKED in list:\n%s", edgeList)
	}
	restartedBackup := m3StartLogged(t, edgeBin, []string{"--config", edgeCfgs["backup"]}, edgeLogs["backup"])
	procs = append(procs, restartedBackup)
	edgeCmds["backup"] = restartedBackup
	waitTCP(t, backupListen, 10*time.Second)
	m3WaitLogCount(t, edgeLogs["backup"], "edge backhaul established", backupEstablishedBefore+1, 10*time.Second)
	m3RunOK(t, e, session1, "linux.whoami")
	m3RunOK(t, e, session2, "linux.whoami")

	// PKI role cert issuance/revocation is wired through the control plane.
	rolePrefix := filepath.Join(dir, "role-ai")
	roleOut := e.mustCtl("pki", "issue-role", "--role", "ai", "--name", "recon",
		"--ttl", "1h", "--out-prefix", rolePrefix)
	roleFields := strings.Fields(strings.Split(roleOut, "\n")[0])
	if len(roleFields) < 2 || roleFields[0] != "certificate" {
		t.Fatalf("unexpected pki issue output: %q", roleOut)
	}
	roleSerial := roleFields[1]
	certRaw, err := os.ReadFile(rolePrefix + ".crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certRaw)
	if block == nil {
		t.Fatal("role cert not PEM")
	}
	roleCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if role, ok := pki.RoleFromCertificate(roleCert); !ok || role != pki.RoleAI {
		t.Fatalf("role extension = %q, %v", role, ok)
	}
	caRaw, err := os.ReadFile(rolePrefix + "-ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		t.Fatal("bad role CA PEM")
	}
	if _, err := roleCert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("role cert verify: %v", err)
	}
	e.mustCtl("pki", "revoke", roleSerial)
	if out := e.mustCtl("pki", "list", "--domain", "control"); !strings.Contains(out, roleSerial) {
		t.Fatalf("revoked role cert missing from list:\n%s", out)
	}

	// Large result -> encrypted blob. Artifact decrypts correctly, while the
	// on-disk DB/blob files must contain no plaintext markers.
	marker := "M3-BLOB-EVIDENCE-MARKER-7f3a"
	evidencePath := filepath.Join(dir, "evidence.bin")
	if err := os.WriteFile(evidencePath, bytes.Repeat([]byte(marker), 2000), 0o600); err != nil {
		t.Fatal(err)
	}
	catOut := m3RunOK(t, e, session1, "linux.cat", "--param", "path="+evidencePath)
	match := regexp.MustCompile(`Artifact:\s+([0-9a-f]{64})`).FindStringSubmatch(catOut)
	if len(match) != 2 {
		t.Fatalf("no artifact id in large linux.cat output:\n%s", catOut)
	}
	artifactID := match[1]
	gotArtifact := filepath.Join(dir, "artifact.bin")
	e.mustCtl("artifact", "get", artifactID, "--out", gotArtifact)
	gotBytes, err := os.ReadFile(gotArtifact)
	if err != nil || !bytes.Contains(gotBytes, []byte(marker)) {
		t.Fatalf("artifact decrypt mismatch: len=%d err=%v", len(gotBytes), err)
	}

	dbRaw, err := os.ReadFile(filepath.Join(dataDir, "teamserver.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secretMarker := range []string{"m3lab", "vrf-m3", "desktop-sync", marker} {
		if bytes.Contains(dbRaw, []byte(secretMarker)) {
			t.Fatalf("encrypted DB leaks plaintext %q", secretMarker)
		}
	}
	blobFiles, _ := filepath.Glob(filepath.Join(dataDir, "blobs", "*", "*"))
	if len(blobFiles) == 0 {
		t.Fatal("no blob file created for large result")
	}
	for _, path := range blobFiles {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(marker)) || !bytes.HasPrefix(raw, []byte("CSBLOB01")) {
			t.Fatalf("blob %s is not encrypted ciphertext", path)
		}
	}
	for _, sealed := range []string{
		filepath.Join(dataDir, "server_key.sealed"),
		filepath.Join(dataDir, "pki", "ca_control.key"),
		filepath.Join(dataDir, "pki", "ca_edge.key"),
	} {
		raw, err := os.ReadFile(sealed)
		if err != nil {
			t.Fatalf("read sealed file %s: %v", sealed, err)
		}
		if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte("private_key")) {
			t.Fatalf("sealed file %s leaks key material", sealed)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "operator.token")); !os.IsNotExist(err) {
		t.Fatal("plaintext operator.token must not exist in envelope mode")
	}
	envelopePath := filepath.Join(dataDir, "key_envelope.sealed")
	if _, err := os.Stat(envelopePath); err != nil {
		t.Fatalf("key envelope missing before shred: %v", err)
	}

	// Crypto-shredding the key envelope and stopping the server makes DB/Blob
	// unrecoverable. Restarting with the same passphrase must refuse to run.
	e.mustCtl("key", "shred", "--confirm", "--confirm-phrase", "SHRED-ENVELOPE", "--hardware-key", shredPrivPath)
	waitCh := make(chan error, 1)
	exitedCmd := e.tsCmd
	go func() { waitCh <- exitedCmd.Wait() }()
	select {
	case <-waitCh:
	case <-time.After(10 * time.Second):
		t.Fatal("teamserver did not exit after envelope shred")
	}
	e.tsCmd = nil
	if _, err := os.Stat(envelopePath); !os.IsNotExist(err) {
		t.Fatalf("key_envelope.sealed still exists after shred: %v", err)
	}
	// Raw DB and blobs remain ciphertext after the process is gone.
	dbRaw, err = os.ReadFile(filepath.Join(dataDir, "teamserver.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(dbRaw, []byte("m3lab")) || bytes.Contains(dbRaw, []byte(marker)) {
		t.Fatal("database became plaintext after shred")
	}
	restartCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	restart := exec.CommandContext(restartCtx, teamserver, tsBaseArgs...)
	restartOut, restartErr := restart.CombinedOutput()
	cancel()
	if restartErr == nil {
		t.Fatal("teamserver restarted after key envelope shred")
	}
	if !strings.Contains(string(restartOut), "key_envelope") && !strings.Contains(string(restartOut), "database exists") {
		t.Fatalf("unexpected restart failure after shred:\n%s", restartOut)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestM3DeadManFreezeAndUnlock(t *testing.T) {
	if testing.Short() {
		t.Skip("M3 dead-man e2e skipped in -short")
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
	if err := os.WriteFile(passPath, []byte("m3-deadman-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	args := []string{
		"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", "127.0.0.1:0", "--web-addr", "127.0.0.1:0",
		"--implant-addr", implantAddr,
		"--edge-addr", "127.0.0.1:0", "--operator-token", "deadman-token-012345",
		"--passphrase-file", passPath, "--deadman-timeout", "3s",
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: dataDir, xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
	}
	tsCmd := m3StartLogged(t, teamserver, args, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	waitTCP(t, adminAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "deadman-token-012345")
	e.mustCtl("listener", "create", "--name", "deadman-listener",
		"--url", "http://"+implantAddr, "--vrf", "vrf-dead", "--scope", "127.0.0.0/8")

	// Activity pushes the freeze deadline out.
	time.Sleep(1 * time.Second)
	e.mustCtl("keepalive")
	time.Sleep(1500 * time.Millisecond)
	if tsCmd.ProcessState != nil {
		t.Fatal("dead-man switch fired despite keepalive")
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- tsCmd.Wait() }()
	select {
	case <-waitCh:
	case <-time.After(8 * time.Second):
		t.Fatal("dead-man switch did not freeze the teamserver")
	}
	envelopePath := filepath.Join(dataDir, "key_envelope.sealed")
	if _, err := os.Stat(envelopePath); err != nil {
		t.Fatalf("dead-man default must preserve key envelope for cold unlock: %v", err)
	}

	// Cold restart with the same passphrase unlocks the DB and preserves data.
	admin2 := "127.0.0.1:" + itoa(freePort(t))
	implant2 := "127.0.0.1:" + itoa(freePort(t))
	args2 := []string{
		"--data-dir", dataDir, "--admin-addr", admin2, "--admin-mtls-addr", "127.0.0.1:0", "--web-addr", "127.0.0.1:0",
		"--implant-addr", implant2,
		"--edge-addr", "127.0.0.1:0", "--operator-token", "deadman-token-012345",
		"--passphrase-file", passPath,
	}
	tsCmd2 := m3StartLogged(t, teamserver, args2, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd2) })
	waitTCP(t, admin2, 10*time.Second)
	e.adminAddr = admin2
	e.mustCtl("login", "--server", admin2, "--token", "deadman-token-012345")
	out := e.mustCtl("listener", "list")
	if !strings.Contains(out, "deadman-listener") {
		t.Fatalf("listener missing after cold unlock:\n%s", out)
	}
}

// keep net import used if helpers change.
var _ = net.IP{}
