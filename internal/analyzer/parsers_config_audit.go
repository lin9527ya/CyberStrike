package analyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// Config/source/IaC audit parser. It extracts high-signal misconfiguration
// findings (SSH/TLS/source APIs, Dockerfiles, Compose, Kubernetes workloads and
// RBAC) as SECURITY_CONTROL facts anchored by parser+rule+evidence reference.
// Raw matched values are never stored in claims; the generic secret scanner
// still runs on the same text artifact and redacts credential material.

const maxYAMLDocs = 64

type configAuditRule struct {
	rule     string
	severity string
	source   bool
	re       *regexp.Regexp
}

var configAuditRules = []configAuditRule{
	{"ssh_permit_root_login", "high", false, regexp.MustCompile(`(?im)^\s*PermitRootLogin\s+yes\b`)},
	{"ssh_empty_passwords", "high", false, regexp.MustCompile(`(?im)^\s*PermitEmptyPasswords\s+yes\b`)},
	{"ssh_password_auth_enabled", "medium", false, regexp.MustCompile(`(?im)^\s*PasswordAuthentication\s+yes\b`)},
	{"ssh_pubkey_disabled", "medium", false, regexp.MustCompile(`(?im)^\s*PubkeyAuthentication\s+no\b`)},
	{"ssh_x11_forwarding", "low", false, regexp.MustCompile(`(?im)^\s*X11Forwarding\s+yes\b`)},
	{"ssh_protocol_v1", "high", false, regexp.MustCompile(`(?im)^\s*Protocol\s+1\b`)},
	{"tls_verify_disabled", "high", false, regexp.MustCompile(`(?i)\b(?:verify_ssl|ssl_verify|tls_verify|verify_tls)\s*[:=]\s*false\b`)},
	{"tls_insecure_skip_verify", "high", false, regexp.MustCompile(`(?i)\bInsecureSkipVerify\s*:\s*true\b`)},
	{"tls_reject_unauthorized_false", "high", false, regexp.MustCompile(`(?i)\brejectUnauthorized\s*:\s*false\b`)},
	{"node_tls_reject_unauthorized_zero", "high", false, regexp.MustCompile(`(?i)\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b`)},
	{"nginx_weak_tls_protocol", "high", false, regexp.MustCompile(`(?i)\bssl_protocols\s+[^;]*(?:TLSv1(?:\.1)?|SSLv[23])`)},
	{"nginx_autoindex_on", "low", false, regexp.MustCompile(`(?i)\bautoindex\s+on\s*;`)},
	{"nginx_server_tokens_on", "low", false, regexp.MustCompile(`(?i)\bserver_tokens\s+on\s*;`)},
	{"dockerfile_user_root", "medium", false, regexp.MustCompile(`(?im)^\s*USER\s+(?:root|0)(?::\d+)?\s*$`)},
	{"dockerfile_privileged_flag", "medium", false, regexp.MustCompile(`(?im)\bRUN\b[^\n]*--privileged\b`)},
	{"dockerfile_remote_add", "medium", false, regexp.MustCompile(`(?im)^\s*ADD\s+https?://`)},
	{"python_subprocess_shell_true", "medium", true, regexp.MustCompile(`(?i)\bsubprocess\.[A-Za-z_]+\([^)\n]*\bshell\s*=\s*True\b`)},
	{"python_os_system", "medium", true, regexp.MustCompile(`(?i)\bos\.system\s*\(`)},
	{"python_pickle_deserialize", "medium", true, regexp.MustCompile(`(?i)\bpickle\.loads?\s*\(`)},
	{"world_writable_chmod", "medium", true, regexp.MustCompile(`(?i)\bchmod\s+(?:-[A-Za-z]+\s+)?0?777\b`)},
}

func (s *parserState) addConfigFinding(rule, severity, parser, ref string, detail map[string]any) error {
	anchorValue := truncateStr(parser+"|"+rule+"|"+ref, 512)
	claim := map[string]any{
		"rule": rule, "severity": severity, "parser": parser, "ref": truncateStr(ref, 256),
	}
	for k, v := range detail {
		claim[k] = v
	}
	raw, _ := json.Marshal(claim)
	return s.addFact(&pb.OfflineFact{
		EntityType: pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL,
		AnchorType: "config_misconfig", AnchorValue: anchorValue, ClaimKey: "config_misconfig",
		ClaimValueJson: string(raw),
		TaintLevel:     pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
		Verification:   pb.Verification_VERIFICATION_INFERRED,
		SourceParser:   parser, EvidenceRef: truncateStr(ref, 512),
	})
}

func lineNumberAt(data []byte, offset int) int {
	if offset > len(data) {
		offset = len(data)
	}
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}

func sourceLikePath(prefix string) bool {
	lower := strings.ToLower(strings.ReplaceAll(prefix, "\\", "/"))
	for _, ext := range []string{".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rb", ".php", ".java", ".cs", ".sh"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func yamlMap(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if ks, ok := k.(string); ok {
				out[ks] = normalizeYAML(val)
			}
		}
		return out
	}
	return nil
}

func normalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = normalizeYAML(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if ks, ok := k.(string); ok {
				out[ks] = normalizeYAML(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = normalizeYAML(val)
		}
		return out
	default:
		return v
	}
}

func yamlString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func yamlBoolTrue(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	b, _ := m[key].(bool)
	return b
}

func yamlList(m map[string]any, key string) []any {
	if m == nil {
		return nil
	}
	list, _ := m[key].([]any)
	return list
}

func yamlStringList(v any) []string {
	out := []string{}
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) != "" {
			out = append(out, strings.TrimSpace(t))
		}
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

func yamlIntZero(v any, key string) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	switch n := m[key].(type) {
	case int:
		return n == 0
	case int64:
		return n == 0
	case uint64:
		return n == 0
	case float64:
		return n == 0
	}
	return false
}

func (s *parserState) yamlFinding(rule, severity, ref string, detail map[string]any) error {
	return s.addConfigFinding(rule, severity, "iac-audit/v1", ref, detail)
}

func (s *parserState) auditKubernetes(doc map[string]any, refBase string, idx int) (int, error) {
	kind := yamlString(doc, "kind")
	meta := yamlMap(doc["metadata"])
	name := yamlString(meta, "name")
	ns := yamlString(meta, "namespace")
	ref := fmt.Sprintf("%s:doc=%d:%s/%s", refBase, idx, kind, name)
	detailBase := map[string]any{"resource_kind": kind, "resource_name": truncateStr(name, 128)}
	if ns != "" {
		detailBase["namespace"] = truncateStr(ns, 128)
	}
	count := 0
	add := func(rule, severity string) error {
		count++
		return s.yamlFinding(rule, severity, ref, detailBase)
	}
	spec := yamlMap(doc["spec"])
	var podSpec map[string]any
	switch kind {
	case "Pod":
		podSpec = spec
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		podSpec = yamlMap(yamlMap(spec["template"])["spec"])
	case "CronJob":
		jobTemplate := yamlMap(spec["jobTemplate"])
		jobSpec := yamlMap(jobTemplate["spec"])
		template := yamlMap(jobSpec["template"])
		podSpec = yamlMap(template["spec"])
	case "ClusterRole", "Role":
		for _, ruleAny := range yamlList(doc, "rules") {
			rule := yamlMap(ruleAny)
			apiGroups := yamlStringList(rule["apiGroups"])
			resources := yamlStringList(rule["resources"])
			verbs := yamlStringList(rule["verbs"])
			wildAPI, wildRes, wildVerb := containsString(apiGroups, "*"), containsString(resources, "*"), containsString(verbs, "*")
			if wildVerb && wildRes && wildAPI {
				if err := add("k8s_wildcard_rbac", "high"); err != nil {
					return count, err
				}
				break
			}
		}
	}
	if podSpec != nil {
		if yamlBoolTrue(podSpec, "hostNetwork") {
			if err := add("k8s_host_network", "medium"); err != nil {
				return count, err
			}
		}
		if yamlBoolTrue(podSpec, "hostPID") {
			if err := add("k8s_host_pid", "high"); err != nil {
				return count, err
			}
		}
		if yamlBoolTrue(podSpec, "hostIPC") {
			if err := add("k8s_host_ipc", "medium"); err != nil {
				return count, err
			}
		}
		for _, volAny := range yamlList(podSpec, "volumes") {
			vol := yamlMap(volAny)
			if _, ok := vol["hostPath"]; ok {
				if err := add("k8s_hostpath_mount", "high"); err != nil {
					return count, err
				}
				break
			}
		}
		for _, key := range []string{"containers", "initContainers"} {
			for _, cAny := range yamlList(podSpec, key) {
				c := yamlMap(cAny)
				sc := yamlMap(c["securityContext"])
				if yamlBoolTrue(sc, "privileged") {
					if err := add("k8s_privileged_container", "high"); err != nil {
						return count, err
					}
				}
				if yamlBoolTrue(sc, "allowPrivilegeEscalation") {
					if err := add("k8s_allow_privilege_escalation", "medium"); err != nil {
						return count, err
					}
				}
				if yamlIntZero(c, "runAsUser") || yamlIntZero(sc, "runAsUser") {
					if err := add("k8s_run_as_root", "medium"); err != nil {
						return count, err
					}
				}
				caps := yamlMap(sc["capabilities"])
				for _, capName := range yamlStringList(caps["add"]) {
					upper := strings.ToUpper(capName)
					if upper == "SYS_ADMIN" || upper == "NET_ADMIN" || upper == "ALL" {
						if err := add("k8s_dangerous_capability", "high"); err != nil {
							return count, err
						}
						break
					}
				}
			}
		}
	}
	return count, nil
}

func (s *parserState) auditCompose(doc map[string]any, refBase string, idx int) (int, error) {
	services := yamlMap(doc["services"])
	if services == nil {
		return 0, nil
	}
	count := 0
	for svcName, svcAny := range services {
		svc := yamlMap(svcAny)
		if svc == nil {
			continue
		}
		ref := fmt.Sprintf("%s:doc=%d:service=%s", refBase, idx, svcName)
		detail := map[string]any{"service": truncateStr(svcName, 128)}
		add := func(rule, severity string) error {
			count++
			return s.yamlFinding(rule, severity, ref, detail)
		}
		if yamlBoolTrue(svc, "privileged") {
			if err := add("compose_privileged", "high"); err != nil {
				return count, err
			}
		}
		if strings.EqualFold(yamlString(svc, "network_mode"), "host") {
			if err := add("compose_host_network", "medium"); err != nil {
				return count, err
			}
		}
		if strings.EqualFold(yamlString(svc, "pid"), "host") {
			if err := add("compose_host_pid", "medium"); err != nil {
				return count, err
			}
		}
		user := yamlString(svc, "user")
		if user == "root" || user == "0" || strings.HasPrefix(user, "0:") || strings.HasPrefix(user, "root:") {
			if err := add("compose_root_user", "medium"); err != nil {
				return count, err
			}
		}
		for _, capName := range yamlStringList(svc["cap_add"]) {
			upper := strings.ToUpper(capName)
			if upper == "SYS_ADMIN" || upper == "NET_ADMIN" || upper == "ALL" {
				if err := add("compose_dangerous_capability", "high"); err != nil {
					return count, err
				}
				break
			}
		}
		for _, volAny := range yamlList(svc, "volumes") {
			vol := ""
			switch v := volAny.(type) {
			case string:
				vol = v
			case map[string]any:
				vol = yamlString(v, "source") + ":" + yamlString(v, "target")
			}
			if strings.Contains(vol, "/var/run/docker.sock") {
				if err := add("compose_docker_socket_mount", "high"); err != nil {
					return count, err
				}
				break
			}
		}
	}
	return count, nil
}

// parseConfigAudit scans UTF-8 config/source/IaC text. It returns the detector
// name when findings were emitted, an empty string when nothing matched, or an
// error when bounded YAML limits are exceeded.
func (s *parserState) parseConfigAudit(data []byte, prefix string) (string, error) {
	refBase := prefixOr(prefix, "blob")
	detector := ""
	// Bounded YAML/Compose/Kubernetes audit.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	iacFindings := 0
	docs := 0
	for {
		var rawDoc any
		err := dec.Decode(&rawDoc)
		if err == io.EOF {
			break
		}
		if err != nil {
			// Not valid YAML (or partial); fall back to text rules below.
			break
		}
		docs++
		if docs > maxYAMLDocs {
			return "", fmt.Errorf("analyzer: YAML document limit %d exceeded", maxYAMLDocs)
		}
		doc := yamlMap(normalizeYAML(rawDoc))
		if doc == nil {
			continue
		}
		if kind := yamlString(doc, "kind"); kind != "" && yamlString(doc, "apiVersion") != "" {
			n, aerr := s.auditKubernetes(doc, refBase, docs)
			if aerr != nil {
				return "", aerr
			}
			iacFindings += n
		} else if yamlMap(doc["services"]) != nil {
			n, aerr := s.auditCompose(doc, refBase, docs)
			if aerr != nil {
				return "", aerr
			}
			iacFindings += n
		}
	}
	if iacFindings > 0 {
		detector = "iac-audit"
	}
	// Text rules (SSH/TLS/nginx/Dockerfile/source APIs).
	sourceFindings, configFindings := 0, 0
	for _, rule := range configAuditRules {
		locs := rule.re.FindAllIndex(data, 32)
		for _, loc := range locs {
			line := lineNumberAt(data, loc[0])
			ref := fmt.Sprintf("%s:line=%d", refBase, line)
			if err := s.addConfigFinding(rule.rule, rule.severity, "config-audit/v1", ref,
				map[string]any{"line": line}); err != nil {
				return "", err
			}
			if rule.source {
				sourceFindings++
			} else {
				configFindings++
			}
		}
	}
	if detector == "" {
		switch {
		case sourceFindings > 0 || (configFindings+sourceFindings > 0 && sourceLikePath(prefix)):
			detector = "source-audit"
		case configFindings > 0 || sourceFindings > 0:
			detector = "config-audit"
		}
	}
	return detector, nil
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
