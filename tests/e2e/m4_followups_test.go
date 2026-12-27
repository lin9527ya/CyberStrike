package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const signedCapabilityTemplate = `capability:
  id: "%s"
  version: "1.0.0"
  intent_tags: ["file_transfer"]
  summary: "signed manifest fixture"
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
    output_normalizer: "norm.linux.signed.write.v1"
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

// TestM4CapabilityColdRootSignature verifies that once the Teamserver is
// configured with an offline Ed25519 cold-root public key, dynamic capability
// manifests must carry a valid detached signature. It covers unsigned refusal,
// tampered manifest refusal, signed publish, persisted reload verification and
// signed --capability-dir loading.
func TestM4CapabilityColdRootSignature(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 capability signature e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	c2ctl := buildBinary(t, root, binDir, "./cmd/c2ctl", "c2ctl")

	coldPriv := filepath.Join(dir, "cold_root.pem")
	coldPub := filepath.Join(dir, "cold_root.pub")
	gen := exec.Command(c2ctl, "pki", "cold-root", "--out", coldPriv, "--pub-out", coldPub)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("cold-root generate: %v\n%s", err, out)
	}

	startServer := func(tag string, extra ...string) (*e2eEnv, *exec.Cmd) {
		t.Helper()
		dataDir := filepath.Join(dir, "data-"+tag)
		adminAddr := "127.0.0.1:" + itoa(freePort(t))
		implantAddr := "127.0.0.1:" + itoa(freePort(t))
		tsLog := filepath.Join(dir, "teamserver-"+tag+".log")
		args := []string{
			"--data-dir", dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", "127.0.0.1:0",
			"--web-addr", "127.0.0.1:0", "--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
			"--operator-token", "cap-operator-token", "--capability-pubkey", coldPub,
		}
		args = append(args, extra...)
		cmd := m3StartLogged(t, teamserver, args, tsLog)
		caseDir := filepath.Join(dir, "xdg-"+tag)
		env := &e2eEnv{
			t: t, root: root, dir: dir, dataDir: dataDir, xdg: caseDir,
			teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog,
		}
		waitTCP(t, adminAddr, 10*time.Second)
		waitTCP(t, implantAddr, 10*time.Second)
		env.mustCtl("login", "--server", adminAddr, "--token", "cap-operator-token", "--name", "cap-admin")
		return env, cmd
	}

	env, ts := startServer("main")
	t.Cleanup(func() { m3Kill(ts) })

	validPath := filepath.Join(dir, "signed-manifest.yaml")
	if err := os.WriteFile(validPath, []byte(fmt.Sprintf(signedCapabilityTemplate, "linux.signed.write")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := env.mustCtl("capability", "lint", "--file", validPath); !strings.Contains(out, "passed linter") {
		t.Fatalf("manifest lint failed:\n%s", out)
	}
	if out, err := env.ctl("capability", "publish", "--file", validPath); err == nil || !strings.Contains(out, "signature required") {
		t.Fatalf("unsigned publish not rejected: err=%v out=%s", err, out)
	}
	if out := env.mustCtl("capability", "sign", "--file", validPath, "--key", coldPriv); !strings.Contains(out, "signed") {
		t.Fatalf("capability sign failed:\n%s", out)
	}
	sigPath := validPath + ".sig"
	if fi, err := os.Stat(sigPath); err != nil || fi.Size() != 64 {
		t.Fatalf("signature file missing or wrong size: fi=%v err=%v", fi, err)
	}
	if out := env.mustCtl("capability", "publish", "--file", validPath, "--signature-file", sigPath); !strings.Contains(out, "signed=true") {
		t.Fatalf("signed publish failed:\n%s", out)
	}
	if out := env.mustCtl("capabilities"); !strings.Contains(out, "linux.signed.write") {
		t.Fatalf("signed capability missing from registry:\n%s", out)
	}

	// Inline signing via --key must also work.
	if out := env.mustCtl("capability", "publish", "--file", validPath, "--key", coldPriv); !strings.Contains(out, "signed=true") {
		t.Fatalf("inline-signed publish failed:\n%s", out)
	}

	// Tampering with the manifest while reusing the old signature must fail.
	tamperedPath := filepath.Join(dir, "tampered-manifest.yaml")
	tampered := strings.Replace(signedCapabilityTemplate, "signed manifest fixture", "tampered manifest fixture", 1)
	if err := os.WriteFile(tamperedPath, []byte(fmt.Sprintf(tampered, "linux.signed.write")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := env.ctl("capability", "publish", "--file", tamperedPath, "--signature-file", sigPath); err == nil || !strings.Contains(out, "signature verification failed") {
		t.Fatalf("tampered manifest accepted: err=%v out=%s", err, out)
	}

	// Restart with a signed --capability-dir: the persisted signed manifest
	// must survive signature verification and the directory manifest is loaded.
	capDir := filepath.Join(dir, "capdir")
	if err := os.MkdirAll(capDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dirManifest := filepath.Join(capDir, "signed-dir.yaml")
	if err := os.WriteFile(dirManifest, []byte(fmt.Sprintf(signedCapabilityTemplate, "linux.signed.dir")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(c2ctl, "capability", "sign", "--file", dirManifest, "--key", coldPriv).CombinedOutput(); err != nil {
		t.Fatalf("sign directory manifest: %v\n%s", err, out)
	}
	env2, ts2 := startServer("reload", "--capability-dir", capDir)
	if out := env2.mustCtl("capabilities"); !strings.Contains(out, "linux.signed.dir") {
		t.Fatalf("signed capability-dir manifest missing:\n%s", out)
	}
	m3Kill(ts2)

	// Stop the original server before reopening its database in another
	// process; the signed persisted manifest must pass verification on reload.
	m3Kill(ts)

	// Persisted DB reload on the original data dir (second process, same DB).
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog2 := filepath.Join(dir, "teamserver-reload-original.log")
	ts3 := m3StartLogged(t, teamserver, []string{
		"--data-dir", env.dataDir, "--admin-addr", adminAddr, "--admin-mtls-addr", "127.0.0.1:0",
		"--web-addr", "127.0.0.1:0", "--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "cap-operator-token", "--capability-pubkey", coldPub,
	}, tsLog2)
	t.Cleanup(func() { m3Kill(ts3) })
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, implantAddr, 10*time.Second)
	env3 := &e2eEnv{
		t: t, root: root, dir: dir, dataDir: env.dataDir, xdg: filepath.Join(dir, "xdg-reload-original"),
		teamserver: teamserver, c2ctl: c2ctl, adminAddr: adminAddr, implantAddr: implantAddr, tsLog: tsLog2,
	}
	env3.mustCtl("login", "--server", adminAddr, "--token", "cap-operator-token", "--name", "cap-admin")
	if out := env3.mustCtl("capabilities"); !strings.Contains(out, "linux.signed.write") {
		t.Fatalf("signed persisted capability missing after restart:\n%s", out)
	}

	// An unsigned manifest in --capability-dir must fail closed at startup.
	badCapDir := filepath.Join(dir, "badcapdir")
	if err := os.MkdirAll(badCapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badCapDir, "bad.yaml"),
		[]byte(fmt.Sprintf(signedCapabilityTemplate, "linux.signed.bad")), 0o600); err != nil {
		t.Fatal(err)
	}
	badCmd := exec.Command(teamserver, "--data-dir", filepath.Join(dir, "data-badcap"),
		"--admin-addr", "127.0.0.1:0", "--admin-mtls-addr", "127.0.0.1:0", "--web-addr", "-",
		"--implant-addr", "127.0.0.1:0", "--edge-addr", "127.0.0.1:0",
		"--capability-pubkey", coldPub, "--capability-dir", badCapDir)
	badOut, err := badCmd.CombinedOutput()
	if err == nil || !strings.Contains(string(badOut), "signature") {
		t.Fatalf("unsigned capability-dir accepted: err=%v out=%s", err, badOut)
	}
}
