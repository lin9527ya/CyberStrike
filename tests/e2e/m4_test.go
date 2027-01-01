package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/policy"
)

func m4WaitTaskContains(t *testing.T, e *e2eEnv, taskID, want string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		last = e.mustCtl("task", "get", taskID)
		if strings.Contains(last, want) {
			return last
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("task %s did not reach %q; last:\n%s", taskID, want, last)
	return ""
}

func m4ParseTaskID(t *testing.T, out string) string {
	t.Helper()
	fields := strings.Fields(strings.Split(strings.TrimSpace(out), "\n")[0])
	for _, f := range fields {
		if strings.HasPrefix(f, "task=") {
			return strings.TrimPrefix(f, "task=")
		}
	}
	t.Fatalf("could not parse task id from %q", out)
	return ""
}

func m4ParseToken(t *testing.T, out string) uint64 {
	t.Helper()
	for _, field := range strings.Fields(out) {
		if strings.HasPrefix(field, "fencing_token=") {
			n, err := strconv.ParseUint(strings.TrimPrefix(field, "fencing_token="), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	t.Fatalf("no fencing_token in %q", out)
	return 0
}

func TestM4GovernanceLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 governance e2e skipped in -short")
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

	dataDir := filepath.Join(dir, "data")
	passPath := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(passPath, []byte("m4-governance-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	mtlsAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	e := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: dataDir, xdg: filepath.Join(dir, "xdg"),
		teamserver: teamserver, c2ctl: c2ctl, workhorse: workhorse,
		adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
		whLog: filepath.Join(dir, "workhorse.log"),
	}
	tsCmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", mtlsAddr, "--web-addr", "127.0.0.1:0",
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "m4-operator-token", "--passphrase-file", passPath,
	}, tsLog)
	t.Cleanup(func() { m3Kill(tsCmd) })
	for _, addr := range []string{adminAddr, mtlsAddr, implantAddr} {
		waitTCP(t, addr, 10*time.Second)
	}
	e.mustCtl("login", "--server", adminAddr, "--token", "m4-operator-token", "--name", "m4admin")

	var implantProcs []*exec.Cmd
	t.Cleanup(func() {
		for _, p := range implantProcs {
			m3Kill(p)
		}
	})
	startWorker := func(listenerID, name string) string {
		t.Helper()
		cfgPath := filepath.Join(dir, name+".json")
		e.mustCtl("implant", "enroll", "--listener", listenerID, "--name", name,
			"--out", cfgPath, "--sleep", "1", "--jitter", "10")
		cmd := exec.Command(workhorse, "-config", cfgPath)
		logFile, err := os.OpenFile(filepath.Join(dir, name+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start worker %s: %v", name, err)
		}
		implantProcs = append(implantProcs, cmd)
		return name
	}

	// Main lab listener + worker.
	args := []string{"listener", "create", "--name", "m4lab", "--url", "http://" + implantAddr, "--vrf", "vrf-m4"}
	for _, scope := range testScopes() {
		args = append(args, "--scope", scope)
	}
	listenerOut := e.mustCtl(args...)
	listenerID := strings.Fields(listenerOut)[1]
	_ = startWorker(listenerID, "worker-m4")
	sessionID := e.waitForNewSession()

	// Capability registry: valid manifest lints/publishes, invalid one fails
	// the three hard gates.
	validManifest := `capability:
  id: "linux.demo.write"
  version: "1.0.0"
  intent_tags: ["file_transfer"]
  summary: "demo manifest"
  execution:
    os: ["linux"]
    arch: ["amd64"]
    exec_unit: "native"
    implant_classes: ["workhorse"]
    min_integrity: "low"
  io_contract:
    params_schema:
      type: "object"
      required: ["path"]
      properties:
        path: {type: "string"}
    output_normalizer: "norm.linux.demo.write.v1"
  runtime_semantics:
    delivery: "AT_MOST_ONCE"
    lease_mode: "EXCLUSIVE_MUTATE"
  opsec_profile:
    noise_tier: 3
    risk_points: 25
    edr_matrix:
      crowdstrike_falcon: "HIGH_DETECTION"
  footprint:
    mutates_state: true
    footprint_kind: "FILE"
    cleanup_recipe_id: "linux.rm"
    cleanup_param_map:
      path: "{{params.path}}"
  ai_governance:
    ai_allowed: true
    max_deception_score: 40
    requires_clean_state: true
`
	validPath := filepath.Join(dir, "valid-manifest.yaml")
	if err := os.WriteFile(validPath, []byte(validManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := e.mustCtl("capability", "lint", "--file", validPath); !strings.Contains(out, "passed linter") {
		t.Fatalf("capability lint: %s", out)
	}
	if out := e.mustCtl("capability", "publish", "--file", validPath); !strings.Contains(out, "published") {
		t.Fatalf("capability publish: %s", out)
	}
	if out := e.mustCtl("capabilities"); !strings.Contains(out, "linux.demo.write") {
		t.Fatalf("published capability missing from list:\n%s", out)
	}
	invalidManifest := strings.Replace(validManifest, `    cleanup_recipe_id: "linux.rm"`, `    cleanup_recipe_id: ""`, 1)
	invalidPath := filepath.Join(dir, "invalid-manifest.yaml")
	if err := os.WriteFile(invalidPath, []byte(invalidManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := e.ctl("capability", "lint", "--file", invalidPath); err == nil || !strings.Contains(out, "linter rejected") {
		t.Fatalf("invalid manifest accepted: err=%v out=%s", err, out)
	}

	// Policy listing + dry-run simulation.
	if out := e.mustCtl("policy", "list"); !strings.Contains(out, "opsec.noise.high_hitl") || !strings.Contains(out, "roe_version") {
		t.Fatalf("policy list:\n%s", out)
	}
	simAllow := e.mustCtl("policy", "simulate", "--session", sessionID, "--capability", "linux.whoami")
	if !strings.Contains(simAllow, "POLICY_VERDICT_KIND_ALLOW") {
		t.Fatalf("whoami simulate:\n%s", simAllow)
	}
	simUpload := e.mustCtl("policy", "simulate", "--session", sessionID, "--capability", "linux.upload",
		"--param", "path=/tmp/m4-sim", "--param", "data_base64=aGk=")
	if !strings.Contains(simUpload, "POLICY_VERDICT_KIND_REQUIRE_HITL") || !strings.Contains(simUpload, "opsec.noise.high_hitl") {
		t.Fatalf("upload simulate:\n%s", simUpload)
	}
	simForce := e.mustCtl("policy", "simulate", "--session", sessionID, "--capability", "linux.upload",
		"--param", "path=/tmp/m4-sim", "--param", "data_base64=aGk=", "--force")
	if !strings.Contains(simForce, "POLICY_VERDICT_KIND_ALLOW_WITH_WARNING") {
		t.Fatalf("force simulate:\n%s", simForce)
	}
	simAI := e.mustCtl("policy", "simulate", "--session", sessionID, "--capability", "linux.upload",
		"--param", "path=/tmp/m4-sim", "--param", "data_base64=aGk=", "--actor-kind", "AI_AGENT")
	if !strings.Contains(simAI, "POLICY_VERDICT_KIND_REQUIRE_HITL") {
		t.Fatalf("AI simulate:\n%s", simAI)
	}

	// High-noise human task without envelope -> PENDING_APPROVAL.
	hitlPath := filepath.Join(dir, "m4-hitl.txt")
	hitlOut := e.mustCtl("run", sessionID, "linux.upload", "--param", "path="+hitlPath,
		"--param", "data_base64=aGVsbG8=")
	hitlTask := m4ParseTaskID(t, hitlOut)
	if !strings.Contains(hitlOut, "PENDING_APPROVAL") {
		t.Fatalf("high-noise task not held for HITL:\n%s", hitlOut)
	}
	if out := e.mustCtl("approvals", "list"); !strings.Contains(out, hitlTask) {
		t.Fatalf("approval queue missing task:\n%s", out)
	}
	approveOut := e.mustCtl("approvals", "approve", hitlTask, "--reason", "reviewed")
	if !strings.Contains(approveOut, "QUEUED") {
		t.Fatalf("approval did not queue task:\n%s", approveOut)
	}
	m4WaitTaskContains(t, e, hitlTask, "COMMITTED", 20*time.Second)
	if data, err := os.ReadFile(hitlPath); err != nil || string(data) != "hello" {
		t.Fatalf("approved upload missing: %q err=%v", data, err)
	}

	// Pending task across a policy hot reload must be invalidated as stale.
	stalePath := filepath.Join(dir, "m4-stale.txt")
	staleOut := e.mustCtl("run", sessionID, "linux.upload", "--param", "path="+stalePath,
		"--param", "data_base64=aGVsbG8=")
	staleTask := m4ParseTaskID(t, staleOut)
	if !strings.Contains(staleOut, "PENDING_APPROVAL") {
		t.Fatalf("stale HITL task not pending:\n%s", staleOut)
	}
	// Weak policy (allow-all) must fail mandatory regression.
	weakPath := filepath.Join(dir, "weak-policy.yaml")
	if err := os.WriteFile(weakPath, []byte(`version: "weak"
settings:
  roe_version: "roe-1"
rules:
  - id: "allow.all"
    track: "OPSEC"
    priority: 100
    action: "ALLOW"
    when: 'true'
    reason: "allow all"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := e.ctl("policy", "apply", "--file", weakPath); err == nil || !strings.Contains(out, "regression failed") {
		t.Fatalf("weak policy was not rejected: err=%v out=%s", err, out)
	}
	// Valid new version passes regression and hot reloads.
	newPolicy := strings.Replace(policy.DefaultBundleYAML, `version: "m4-default-1"`, `version: "m4-e2e-2"`, 1)
	newPolicyPath := filepath.Join(dir, "policy-v2.yaml")
	if err := os.WriteFile(newPolicyPath, []byte(newPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	applyOut := e.mustCtl("policy", "apply", "--file", newPolicyPath)
	if !strings.Contains(applyOut, "m4-e2e-2") {
		t.Fatalf("policy apply: %s", applyOut)
	}
	staleApprove := e.mustCtl("approvals", "approve", staleTask, "--reason", "late approval")
	if !strings.Contains(staleApprove, "INVALIDATED_STALE") {
		t.Fatalf("stale approval not invalidated:\n%s", staleApprove)
	}
	if _, err := os.Stat(stalePath); !os.IsNotExist(err) {
		t.Fatal("stale approved task still wrote target file")
	}

	// Tactical envelope covers a high-noise task and consumes its risk budget.
	envOut := e.mustCtl("envelope", "create", "--vrf", "vrf-m4", "--capability", "linux.upload",
		"--max-noise", "3", "--risk-budget", "30", "--ttl", "10m", "--reason", "approved wave")
	envFields := strings.Fields(strings.Split(envOut, "\n")[0])
	if len(envFields) < 2 || envFields[0] != "envelope" {
		t.Fatalf("envelope create output: %q", envOut)
	}
	envID := envFields[1]
	envPath := filepath.Join(dir, "m4-envelope.txt")
	envTaskOut := e.mustCtl("run", sessionID, "linux.upload", "--param", "path="+envPath,
		"--param", "data_base64=aGk=", "--envelope", envID, "--wait", "--timeout", "30s")
	if !strings.Contains(envTaskOut, "COMMITTED") {
		t.Fatalf("enveloped upload failed:\n%s", envTaskOut)
	}
	if out := e.mustCtl("envelope", "list", "--vrf", "vrf-m4", "--active"); !strings.Contains(out, envID) || !strings.Contains(out, "30/30") {
		t.Fatalf("envelope list:\n%s", out)
	}
	exhausted := e.mustCtl("policy", "simulate", "--session", sessionID, "--capability", "linux.upload",
		"--param", "path=/tmp/m4-env2", "--param", "data_base64=aGk=", "--envelope", envID)
	if !strings.Contains(exhausted, "POLICY_VERDICT_KIND_REQUIRE_HITL") || !strings.Contains(exhausted, "risk budget") {
		t.Fatalf("exhausted envelope simulate:\n%s", exhausted)
	}
	if out := e.mustCtl("envelope", "revoke", envID, "--reason", "test done"); !strings.Contains(out, "REVOKED") {
		t.Fatalf("envelope revoke: %s", out)
	}

	// Cancellation of a pending-approval task is local and zero-noise.
	cancelPath := filepath.Join(dir, "m4-cancel.txt")
	cancelOut := e.mustCtl("run", sessionID, "linux.upload", "--param", "path="+cancelPath,
		"--param", "data_base64=aGk=")
	cancelTask := m4ParseTaskID(t, cancelOut)
	cancelRes := e.mustCtl("task", "cancel", cancelTask, "--reason", "operator withdrew")
	if !strings.Contains(cancelRes, "CANCELLED_LOCAL") {
		t.Fatalf("task cancel: %s", cancelRes)
	}
	if _, err := os.Stat(cancelPath); !os.IsNotExist(err) {
		t.Fatal("cancelled task executed")
	}

	// MCP lease + human preemption + stale fencing token rejection.
	aiPrefix := filepath.Join(dir, "ai-m4")
	issueOut := e.mustCtl("pki", "issue-role", "--role", "mcp", "--name", "executor", "--ttl", "1h", "--out-prefix", aiPrefix)
	_ = issueOut
	aiXDG := filepath.Join(dir, "xdg-ai-m4")
	loginOut, err := m3RunCtlXDG(e, aiXDG, "login", "--server", mtlsAddr,
		"--cert", aiPrefix+".crt", "--key", aiPrefix+".key", "--ca", aiPrefix+"-ca.crt", "--name", "executor")
	if err != nil {
		t.Fatalf("AI mTLS login: %v\n%s", err, loginOut)
	}
	aiLeaseOut, err := m3RunCtlXDG(e, aiXDG, "lease", "acquire", sessionID, "--mode", "exclusive", "--ttl", "5m")
	if err != nil {
		t.Fatalf("AI lease acquire: %v\n%s", err, aiLeaseOut)
	}
	aiToken := m4ParseToken(t, aiLeaseOut)
	aiPendingPath := filepath.Join(dir, "ai-pending.txt")
	aiPendingOut, err := m3RunCtlXDG(e, aiXDG, "run", sessionID, "linux.upload",
		"--param", "path="+aiPendingPath, "--param", "data_base64=aGk=",
		"--fencing-token", strconv.FormatUint(aiToken, 10))
	if err != nil {
		t.Fatalf("AI leased task create: %v\n%s", err, aiPendingOut)
	}
	aiPendingTask := m4ParseTaskID(t, aiPendingOut)
	if !strings.Contains(aiPendingOut, "PENDING_APPROVAL") {
		t.Fatalf("AI high-noise task not pending:\n%s", aiPendingOut)
	}
	humanLeaseOut := e.mustCtl("lease", "acquire", sessionID, "--mode", "exclusive", "--ttl", "5m")
	humanToken := m4ParseToken(t, humanLeaseOut)
	if humanToken <= aiToken {
		t.Fatalf("human fencing token %d did not increase over AI token %d", humanToken, aiToken)
	}
	preempted := e.mustCtl("task", "get", aiPendingTask)
	if !strings.Contains(preempted, "CANCELLED_PREEMPTED") {
		t.Fatalf("AI pending task not preempted:\n%s", preempted)
	}
	staleAIOut, err := m3RunCtlXDG(e, aiXDG, "run", sessionID, "linux.whoami",
		"--fencing-token", strconv.FormatUint(aiToken, 10))
	if err == nil || !strings.Contains(staleAIOut, "stale fencing token") {
		t.Fatalf("stale fencing token accepted: err=%v out=%s", err, staleAIOut)
	}
	humanRun := e.mustCtl("run", sessionID, "linux.whoami", "--fencing-token", strconv.FormatUint(humanToken, 10),
		"--wait", "--timeout", "30s")
	if !strings.Contains(humanRun, "COMMITTED") {
		t.Fatalf("human task under new fencing token failed:\n%s", humanRun)
	}
	if out := e.mustCtl("lease", "release", sessionID, "--token", strconv.FormatUint(humanToken, 10)); !strings.Contains(out, "LEASE_MODE_FREE") {
		t.Fatalf("lease release: %s", out)
	}

	// RoE hard denial cannot be bypassed by --force.
	roeArgs := []string{"listener", "create", "--name", "roe-narrow", "--url", "http://" + implantAddr,
		"--vrf", "vrf-roe"}
	for _, scope := range testScopes() {
		roeArgs = append(roeArgs, "--scope", scope)
	}
	roeListenerOut := e.mustCtl(roeArgs...)
	roeListenerID := strings.Fields(roeListenerOut)[1]
	_ = startWorker(roeListenerID, "worker-roe")
	roeSession := e.waitForNewSession(sessionID)
	// Narrow the listener RoE scope after check-in; the running session stays
	// online but task creation must now hard-deny with roe.scope.strict_boundary.
	e.mustCtl("listener", "update", "--id", roeListenerID, "--scope", "10.0.0.0/8")
	roeOut := e.mustCtl("run", roeSession, "linux.whoami", "--force", "--wait", "--timeout", "10s")
	if !strings.Contains(roeOut, "REJECTED_POLICY") || !strings.Contains(roeOut, "HARD_DENY") ||
		!strings.Contains(roeOut, "roe.scope.strict_boundary") {
		t.Fatalf("RoE --force was not hard denied:\n%s", roeOut)
	}

	// Sanity: graph read model returns nodes/edges.
	if out := e.mustCtl("graph", "--vrf", "vrf-m4"); !strings.Contains(out, "nodes=") {
		t.Fatalf("graph output: %s", out)
	}
	_ = fmt.Sprintf("")
}
