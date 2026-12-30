package analyzer

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func configFindingRules(t *testing.T, diff *pb.GraphDiff) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, f := range diff.GetFacts() {
		if f.GetAnchorType() == "config_misconfig" {
			if f.GetEntityType() != pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL || f.GetClaimKey() != "config_misconfig" {
				t.Fatalf("unexpected config finding shape: %+v", f)
			}
			for _, rule := range []string{
				"ssh_permit_root_login", "ssh_password_auth_enabled", "ssh_empty_passwords", "ssh_protocol_v1",
				"tls_verify_disabled", "tls_insecure_skip_verify", "nginx_weak_tls_protocol", "dockerfile_user_root",
				"python_subprocess_shell_true", "python_pickle_deserialize", "python_os_system", "world_writable_chmod",
				"k8s_privileged_container", "k8s_host_network", "k8s_hostpath_mount", "k8s_wildcard_rbac",
				"k8s_host_pid", "k8s_allow_privilege_escalation", "k8s_run_as_root",
				"compose_privileged", "compose_host_network", "compose_docker_socket_mount", "compose_dangerous_capability",
			} {
				if strings.Contains(f.GetClaimValueJson(), `"rule":"`+rule+`"`) {
					out[rule]++
				}
			}
		}
	}
	return out
}

func TestParseConfigAuditSSHNGINXAndSecrets(t *testing.T) {
	raw := []byte("PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\nProtocol 1\n" +
		"ssl_protocols TLSv1.1 TLSv1.2;\nautoindex on;\nInsecureSkipVerify: true\n" +
		"password=SuperSecretSSH!42\n")
	artifact := strings.Repeat("7c", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse config audit: %v", err)
	}
	if diff.GetDetector() != "config-audit" {
		t.Fatalf("detector = %q, want config-audit", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	rules := configFindingRules(t, diff)
	for _, want := range []string{
		"ssh_permit_root_login", "ssh_password_auth_enabled", "ssh_empty_passwords", "ssh_protocol_v1",
		"tls_insecure_skip_verify", "nginx_weak_tls_protocol",
	} {
		if rules[want] != 1 {
			t.Errorf("rule %s count=%d, want 1 (all=%v)", want, rules[want], rules)
		}
	}
	if len(factKinds(diff)) == 0 {
		t.Fatal("no facts emitted")
	}
	var secretFacts int
	for _, f := range diff.GetFacts() {
		if f.GetEntityType() == pb.EntityType_ENTITY_TYPE_SECRET {
			secretFacts++
		}
	}
	if secretFacts == 0 {
		t.Fatal("secret scanner did not run alongside config audit")
	}
	rawDiff, _ := protojson.Marshal(diff)
	if strings.Contains(string(rawDiff), "SuperSecretSSH!42") {
		t.Fatalf("plaintext secret leaked in config audit diff: %s", rawDiff)
	}
}

func TestParseConfigAuditSourceRules(t *testing.T) {
	raw := []byte("#!/usr/bin/env python3\nimport subprocess, pickle, os\n" +
		"subprocess.run(cmd, shell=True)\nos.system('true')\n" +
		"data = pickle.loads(blob)\nos.chmod(path, 0o777)\n")
	artifact := strings.Repeat("8d", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse source audit: %v", err)
	}
	if diff.GetDetector() != "source-audit" {
		t.Fatalf("detector = %q, want source-audit", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	rules := configFindingRules(t, diff)
	for _, want := range []string{"python_subprocess_shell_true", "python_os_system", "python_pickle_deserialize"} {
		if rules[want] != 1 {
			t.Errorf("rule %s count=%d, want 1 (all=%v)", want, rules[want], rules)
		}
	}
}

func TestParseConfigAuditComposeAndKubernetesYAML(t *testing.T) {
	compose := []byte(`version: "3.9"
services:
  web:
    image: nginx:latest
    privileged: true
    network_mode: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      password: ComposeSecret!42
`)
	artifact := strings.Repeat("9e", 32)
	diff, err := Parse(artifact, compose, "m5.v3")
	if err != nil {
		t.Fatalf("Parse compose: %v", err)
	}
	if diff.GetDetector() != "iac-audit" {
		t.Fatalf("detector = %q, want iac-audit", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	rules := configFindingRules(t, diff)
	for _, want := range []string{"compose_privileged", "compose_host_network", "compose_docker_socket_mount", "compose_dangerous_capability"} {
		if rules[want] != 1 {
			t.Errorf("rule %s count=%d, want 1 (all=%v)", want, rules[want], rules)
		}
	}
	raw, _ := protojson.Marshal(diff)
	if strings.Contains(string(raw), "ComposeSecret!42") {
		t.Fatalf("compose secret leaked: %s", raw)
	}

	k8s := []byte(`apiVersion: apps/v1
kind: Deployment
metadata:
  name: bad-deploy
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      volumes:
        - name: host
          hostPath:
            path: /
      containers:
        - name: app
          image: example/app:1
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsUser: 0
            capabilities:
              add: ["NET_ADMIN"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: wildcard
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
`)
	artifact2 := strings.Repeat("af", 32)
	diff2, err := Parse(artifact2, k8s, "m5.v3")
	if err != nil {
		t.Fatalf("Parse k8s: %v", err)
	}
	if diff2.GetDetector() != "iac-audit" {
		t.Fatalf("detector = %q, want iac-audit", diff2.GetDetector())
	}
	if err := validateDiff(diff2, artifact2, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	rules2 := configFindingRules(t, diff2)
	for _, want := range []string{
		"k8s_privileged_container", "k8s_host_network", "k8s_host_pid", "k8s_hostpath_mount",
		"k8s_wildcard_rbac", "k8s_allow_privilege_escalation", "k8s_run_as_root",
	} {
		if rules2[want] != 1 {
			t.Errorf("rule %s count=%d, want 1 (all=%v)", want, rules2[want], rules2)
		}
	}
}

func TestParseConfigAuditCleanTextKeepsTextSecretsDetector(t *testing.T) {
	raw := []byte("hello world\nnothing risky here\n")
	diff, err := Parse(strings.Repeat("b1", 32), raw, "m5.v3")
	if err != nil {
		t.Fatal(err)
	}
	if diff.GetDetector() != "text-secrets" {
		t.Fatalf("detector = %q, want text-secrets", diff.GetDetector())
	}
	for _, f := range diff.GetFacts() {
		if f.GetAnchorType() == "config_misconfig" {
			t.Fatalf("clean text produced config finding: %+v", f)
		}
	}
}
