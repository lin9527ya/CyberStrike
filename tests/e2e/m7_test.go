//go:build !windows

package e2e

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func TestM7HardeningDiagnosticsChaosAndRunbooks(t *testing.T) {
	if testing.Short() {
		t.Skip("M7 hardening e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")
	workhorse := buildBinary(t, root, binDir, "./implant/workhorse", "workhorse")

	// Hardware-key (Ed25519 offline signing) configuration for irreversible actions.
	shredKey, err := pki.GenerateColdRoot()
	if err != nil {
		t.Fatal(err)
	}
	shredPriv := filepath.Join(dir, "shred-hardware-key.pem")
	shredPub := filepath.Join(dir, "shred-hardware-pub.pem")
	if err := shredKey.Save(shredPriv); err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(shredKey.Public)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shredPub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m7-hardening-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tsArgs := []string{
		"--data-dir", filepath.Join(dir, "data"), "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr,
		"--web-addr", "127.0.0.1:0", "--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "m7-operator-token", "--passphrase-file", passPath, "--shred-pubkey", shredPub,
	}
	tsCmd := m3StartLogged(t, teamserver, tsArgs, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	for _, addr := range []string{adminAddr, mtlsAddr, implantAddr} {
		waitTCP(t, addr, 10*time.Second)
	}
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: filepath.Join(dir, "data"), xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, workhorse: workhorse,
		adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
	}
	e.mustCtl("login", "--server", adminAddr, "--token", "m7-operator-token", "--name", "m7admin")

	// Listener + worker with a 2s beacon sleep.
	args := []string{"listener", "create", "--name", "m7lab", "--url", "http://" + implantAddr, "--vrf", "vrf-m7"}
	for _, sc := range testScopes() {
		args = append(args, "--scope", sc)
	}
	listenerID := strings.Fields(e.mustCtl(args...))[1]
	cfgPath := filepath.Join(dir, "worker-m7.json")
	e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", "worker-m7", "--out", cfgPath, "--sleep", "2", "--jitter", "0")
	whLog, err := os.OpenFile(filepath.Join(dir, "worker-m7.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	whCmd := exec.Command(workhorse, "-config", cfgPath)
	whCmd.Stdout = whLog
	whCmd.Stderr = whLog
	if err := whCmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m3Kill(whCmd) })
	sessionID := e.waitForNewSession()

	// -------- single-pane diagnostics --------
	whoOut := e.mustCtl("run", sessionID, "linux.whoami", "--wait", "--timeout", "30s")
	whoTask, whoTrace := parseRunHeader(t, whoOut)
	diagMD := e.mustCtl("diagnose", "--task", whoTask)
	for _, want := range []string{"# CyberStrike Diagnostic View", "Probable layer", "task.lifecycle", "COMMITTED", "Events (Outbox)", "Audit Ledger"} {
		if !strings.Contains(diagMD, want) {
			t.Errorf("diagnose markdown missing %q:\n%s", want, diagMD)
		}
	}
	diagJSON := e.mustCtl("diagnose", "--trace", whoTrace, "--format", "json")
	var diagDecoded struct {
		Query         string `json:"query"`
		ProbableLayer string `json:"probable_layer"`
		Summary       string `json:"summary"`
		Tasks         []any  `json:"tasks"`
		Events        []any  `json:"events"`
		Findings      []struct {
			Layer  string `json:"layer"`
			Status string `json:"status"`
		} `json:"findings"`
		Sessions []any `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(diagJSON), &diagDecoded); err != nil {
		t.Fatalf("diagnose JSON: %v\n%s", err, diagJSON)
	}
	if !strings.Contains(diagDecoded.Query, "trace="+whoTrace) || !strings.Contains(diagDecoded.Summary, "tasks=1") ||
		len(diagDecoded.Tasks) != 1 || len(diagDecoded.Events) == 0 || len(diagDecoded.Sessions) == 0 {
		t.Fatalf("diagnose JSON incomplete: %+v\n%s", diagDecoded, diagJSON)
	}

	// High-noise without force -> PENDING_APPROVAL, diagnostics names HITL layer.
	hitlPath := filepath.Join(dir, "m7-hitl.txt")
	hitlOut := e.mustCtl("run", sessionID, "linux.upload", "--param", "path="+hitlPath, "--param", "data_base64=aGk=")
	hitlTask := m4ParseTaskID(t, hitlOut)
	if !strings.Contains(hitlOut, "PENDING_APPROVAL") {
		t.Fatalf("high-noise task not pending approval:\n%s", hitlOut)
	}
	var hitlDiag map[string]any
	if err := json.Unmarshal([]byte(e.mustCtl("diagnose", "--task", hitlTask, "--format", "json")), &hitlDiag); err != nil {
		t.Fatal(err)
	}
	if hitlDiag["probable_layer"] != "governance.hitl" {
		t.Fatalf("HITL diagnostic probable_layer = %v", hitlDiag["probable_layer"])
	}
	e.mustCtl("approvals", "reject", hitlTask, "--reason", "m7 diagnostic drill")
	rejectedDiag := e.mustCtl("diagnose", "--task", hitlTask)
	if !strings.Contains(rejectedDiag, "REJECTED_HUMAN") || !strings.Contains(rejectedDiag, "governance.hitl") {
		t.Fatalf("rejected diagnostic missing state/layer:\n%s", rejectedDiag)
	}

	// -------- concurrent load + SQLite write pressure through real gRPC --------
	const parallel = 8
	var wg sync.WaitGroup
	loadErrs := make(chan error, parallel)
	for i := 0; i < parallel; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, err := e.ctl("run", sessionID, "linux.whoami", "--wait", "--timeout", "30s")
			if err != nil {
				loadErrs <- fmt.Errorf("worker %d: %v\n%s", i, err, out)
				return
			}
			if !strings.Contains(out, "COMMITTED") {
				loadErrs <- fmt.Errorf("worker %d not committed:\n%s", i, out)
			}
		}(i)
	}
	wg.Wait()
	close(loadErrs)
	for err := range loadErrs {
		t.Fatal(err)
	}

	// -------- chaos: pause implant, create queued task, hard-kill/restart server --------
	if err := whCmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	chaosOut := e.mustCtl("run", sessionID, "linux.whoami")
	chaosTask, _ := parseRunHeader(t, chaosOut)
	if err := tsCmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_, _ = tsCmd.Process.Wait()
	tsCmd = m3StartLogged(t, teamserver, tsArgs, tsLog)
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, mtlsAddr, 10*time.Second)
	waitTCP(t, implantAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "m7-operator-token", "--name", "m7admin")
	persisted := e.mustCtl("task", "get", chaosTask)
	if !strings.Contains(persisted, chaosTask) {
		t.Fatalf("queued task lost across restart:\n%s", persisted)
	}
	if err := whCmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	chaosFinal := ""
	for time.Now().Before(deadline) {
		chaosFinal = e.mustCtl("task", "get", chaosTask)
		if strings.Contains(chaosFinal, "COMMITTED") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !strings.Contains(chaosFinal, "COMMITTED") {
		t.Fatalf("chaos task did not commit after server restart + implant resume:\n%s", chaosFinal)
	}
	if out := e.mustCtl("diagnose", "--task", chaosTask); !strings.Contains(out, "task.lifecycle") || !strings.Contains(out, "COMMITTED") {
		t.Fatalf("post-chaos diagnose unexpected:\n%s", out)
	}

	// -------- runbooks + AI incident response --------
	runbooks := e.mustCtl("incident", "list")
	for _, want := range []string{"implant", "edge", "ai", "operator", "teamserver", "freeze"} {
		if !strings.Contains(runbooks, want) {
			t.Errorf("incident list missing %q:\n%s", want, runbooks)
		}
	}
	showTS := e.mustCtl("incident", "show", "teamserver")
	if !strings.Contains(showTS, "SHRED-ENVELOPE") || !strings.Contains(showTS, "hardware") {
		t.Fatalf("teamserver runbook show incomplete:\n%s", showTS)
	}
	// Missing second confirmation/hardware is rejected locally before any RPC.
	if out, err := e.ctl("key", "shred", "--confirm"); err == nil || !strings.Contains(out, "confirm-phrase") {
		t.Fatalf("key shred without second confirmation not rejected: err=%v out=%s", err, out)
	}

	aiPrefix := filepath.Join(dir, "m7-ai")
	issueOut := e.mustCtl("pki", "issue-role", "--role", "mcp", "--name", "m7-ai", "--ttl", "1h", "--out-prefix", aiPrefix)
	issueFields := strings.Fields(strings.Split(issueOut, "\n")[0])
	if len(issueFields) < 2 || issueFields[0] != "certificate" {
		t.Fatalf("issue-role output unexpected: %q", issueOut)
	}
	aiSerial := issueFields[1]
	aiXDG := filepath.Join(dir, "xdg-ai")
	if out, err := m3RunCtlXDG(e, aiXDG, "login", "--server", mtlsAddr,
		"--cert", aiPrefix+".crt", "--key", aiPrefix+".key", "--ca", aiPrefix+"-ca.crt", "--name", "m7-ai"); err != nil {
		t.Fatalf("AI mTLS login failed: %v\n%s", err, out)
	}
	leaseOut, err := m3RunCtlXDG(e, aiXDG, "lease", "acquire", sessionID, "--mode", "exclusive", "--ttl", "5m")
	if err != nil {
		t.Fatalf("AI lease acquire failed: %v\n%s", err, leaseOut)
	}
	aiToken := m4ParseToken(t, leaseOut)
	aiPath := filepath.Join(dir, "m7-ai-pending.txt")
	aiOut, err := m3RunCtlXDG(e, aiXDG, "run", sessionID, "linux.upload",
		"--param", "path="+aiPath, "--param", "data_base64="+base64.StdEncoding.EncodeToString([]byte("ai")),
		"--fencing-token", strconv.FormatUint(aiToken, 10))
	if err != nil {
		t.Fatalf("AI pending task failed: %v\n%s", err, aiOut)
	}
	aiTask := m4ParseTaskID(t, aiOut)
	incidentOut := e.mustCtl("incident", "run", "ai", "--serial", aiSerial, "--agent", "m7-ai")
	if !strings.Contains(incidentOut, "leases_preempted=1") {
		t.Fatalf("AI incident did not preempt lease:\n%s", incidentOut)
	}
	aiTaskState := e.mustCtl("task", "get", aiTask)
	if !strings.Contains(aiTaskState, "CANCELLED_PREEMPTED") {
		t.Fatalf("AI pending task not preempted by incident:\n%s", aiTaskState)
	}
	if out, err := m3RunCtlXDG(e, aiXDG, "sessions", "ls"); err == nil {
		t.Fatalf("revoked AI certificate still usable: out=%s", out)
	}

	// -------- reversible cold-lock runbook preserves envelope for recovery --------
	freezeOut := e.mustCtl("incident", "run", "teamserver", "--mode", "freeze")
	if !strings.Contains(freezeOut, "accepted=true") {
		t.Fatalf("freeze output: %s", freezeOut)
	}
	freezeDone := make(chan error, 1)
	exited := tsCmd
	go func() { freezeDone <- exited.Wait() }()
	select {
	case <-freezeDone:
	case <-time.After(10 * time.Second):
		t.Fatal("teamserver did not exit after reversible freeze")
	}
	tsCmd = nil
	if _, err := os.Stat(filepath.Join(dir, "data", "key_envelope.sealed")); err != nil {
		t.Fatalf("reversible freeze removed key envelope: %v", err)
	}
	// Reversible: restart with the same passphrase recovers state.
	tsCmd = m3StartLogged(t, teamserver, tsArgs, tsLog)
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, mtlsAddr, 10*time.Second)
	e.mustCtl("login", "--server", adminAddr, "--token", "m7-operator-token", "--name", "m7admin")
	if out := e.mustCtl("sessions", "ls"); !strings.Contains(out, sessionID) {
		t.Fatalf("session state not recovered after freeze/restart:\n%s", out)
	}
	if out := e.mustCtl("diagnose", "--session", sessionID); !strings.Contains(out, "# CyberStrike Diagnostic View") {
		t.Fatalf("diagnose after recovery failed:\n%s", out)
	}
}
