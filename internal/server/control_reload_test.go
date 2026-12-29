package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/policy"
)

func TestReloadPolicyEmptyBundleReloadsFromDiskOrDB(t *testing.T) {
	env := newWebTestEnv(t)
	eng, err := policy.DefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	env.app.policyHolder = policy.NewHolder(eng)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	// With no PolicyFile and no persisted bundle, empty YAML reloads default.
	resp, err := cs.ReloadPolicy(ctx, &pb.ReloadPolicyRequest{})
	if err != nil {
		t.Fatalf("reload default: %v", err)
	}
	if resp.GetPolicyVersion() == "" || resp.GetRuleCount() == 0 {
		t.Fatalf("unexpected default reload response: %+v", resp)
	}

	// With PolicyFile configured, empty YAML reloads the file from disk.
	fileYAML := strings.Replace(policy.DefaultBundleYAML, `version: "m4-default-1"`, `version: "m4-file-2"`, 1)
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(fileYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	env.app.cfg.PolicyFile = policyPath
	resp2, err := cs.ReloadPolicy(ctx, &pb.ReloadPolicyRequest{})
	if err != nil {
		t.Fatalf("reload from file: %v", err)
	}
	if !strings.HasPrefix(resp2.GetPolicyVersion(), "m4-file-2@") {
		t.Fatalf("file reload version = %q, want prefix m4-file-2@", resp2.GetPolicyVersion())
	}
	var activeYAML string
	if err := env.app.store.DB().QueryRow(`SELECT bundle_yaml FROM policy_bundles WHERE active = 1`).Scan(&activeYAML); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(activeYAML, "m4-file-2") {
		t.Fatalf("persisted active bundle missing file YAML: %s", activeYAML)
	}

	// Missing policy file must fail precondition explicitly.
	env.app.cfg.PolicyFile = filepath.Join(t.TempDir(), "missing.yaml")
	if _, err := cs.ReloadPolicy(ctx, &pb.ReloadPolicyRequest{}); err == nil {
		t.Fatal("reload with missing policy file unexpectedly succeeded")
	} else {
		mustStatus(t, err, codes.FailedPrecondition, "read policy file")
	}

	// Without PolicyFile, empty YAML reloads the persisted active bundle.
	env.app.cfg.PolicyFile = ""
	resp3, err := cs.ReloadPolicy(ctx, &pb.ReloadPolicyRequest{})
	if err != nil {
		t.Fatalf("reload from db: %v", err)
	}
	if !strings.HasPrefix(resp3.GetPolicyVersion(), "m4-file-2@") {
		t.Fatalf("db reload version = %q, want persisted m4-file-2@", resp3.GetPolicyVersion())
	}
}
