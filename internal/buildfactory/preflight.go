package buildfactory

import (
	"bytes"
	"debug/elf"
	"debug/pe"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
)

// Shannon entropy bits per byte.
func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// RunPreflight performs static hygiene and binary structure checks. It never
// mutates data. Any FAIL check blocks payload issuance.
func RunPreflight(data []byte, sourceRoot string, spec Spec) []Check {
	var checks []Check
	// Source/build path leakage.
	if sourceRoot != "" && len(sourceRoot) > 2 {
		if bytes.Contains(data, []byte(sourceRoot)) {
			checks = append(checks, Check{ID: "preflight.source_path", Status: "FAIL",
				Detail: "binary contains the absolute source path", Evidence: map[string]any{"offset": bytes.Index(data, []byte(sourceRoot))}})
		} else {
			checks = append(checks, Check{ID: "preflight.source_path", Status: "PASS",
				Detail: "no absolute source path embedded"})
		}
	}
	// Forbidden literal strings.
	strFailures := []map[string]any{}
	for _, needle := range spec.Hygiene.ForbiddenStrings {
		if needle == "" {
			continue
		}
		if idx := bytes.Index(data, []byte(needle)); idx >= 0 {
			strFailures = append(strFailures, map[string]any{"pattern": needle, "offset": idx})
		}
	}
	if len(strFailures) > 0 {
		checks = append(checks, Check{ID: "preflight.forbidden_strings", Status: "FAIL",
			Detail: fmt.Sprintf("%d forbidden string(s) found in binary", len(strFailures)), Evidence: map[string]any{"matches": strFailures}})
	} else {
		checks = append(checks, Check{ID: "preflight.forbidden_strings", Status: "PASS",
			Detail: fmt.Sprintf("%d configured forbidden string(s) absent", len(spec.Hygiene.ForbiddenStrings))})
	}
	// Forbidden plaintext domains (case-insensitive substring).
	lower := bytes.ToLower(data)
	domainFailures := []map[string]any{}
	for _, domain := range spec.Hygiene.ForbiddenDomains {
		if domain == "" {
			continue
		}
		if idx := bytes.Index(lower, []byte(domain)); idx >= 0 {
			domainFailures = append(domainFailures, map[string]any{"pattern": domain, "offset": idx})
		}
	}
	if len(domainFailures) > 0 {
		checks = append(checks, Check{ID: "preflight.forbidden_domains", Status: "FAIL",
			Detail: fmt.Sprintf("%d forbidden plaintext domain(s) leaked", len(domainFailures)), Evidence: map[string]any{"matches": domainFailures}})
	} else {
		checks = append(checks, Check{ID: "preflight.forbidden_domains", Status: "PASS",
			Detail: fmt.Sprintf("%d configured forbidden domain(s) absent", len(spec.Hygiene.ForbiddenDomains))})
	}
	// Private rule suite (regex, fail/warn).
	ruleFails, ruleWarns := []map[string]any{}, []map[string]any{}
	for _, rule := range spec.Hygiene.Rules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			continue
		}
		if loc := re.FindIndex(data); loc != nil {
			hit := map[string]any{"rule": rule.ID, "offset": loc[0], "length": loc[1] - loc[0]}
			if rule.Severity == "warn" {
				ruleWarns = append(ruleWarns, hit)
			} else {
				ruleFails = append(ruleFails, hit)
			}
		}
	}
	switch {
	case len(ruleFails) > 0:
		checks = append(checks, Check{ID: "preflight.rules", Status: "FAIL",
			Detail: fmt.Sprintf("%d private rule(s) matched", len(ruleFails)), Evidence: map[string]any{"matches": ruleFails, "warns": ruleWarns}})
	case len(ruleWarns) > 0:
		checks = append(checks, Check{ID: "preflight.rules", Status: "WARN",
			Detail: fmt.Sprintf("%d warning rule(s) matched", len(ruleWarns)), Evidence: map[string]any{"matches": ruleWarns}})
	default:
		checks = append(checks, Check{ID: "preflight.rules", Status: "PASS",
			Detail: fmt.Sprintf("%d private rule(s) clean", len(spec.Hygiene.Rules))})
	}
	checks = append(checks, embeddedConfigChecks(data, spec)...)
	checks = append(checks, yaraPreflightChecks(data, spec)...)
	checks = append(checks, binaryStructureChecks(data)...)
	return checks
}

// embeddedConfigChecks decodes base64/JSON embedded implant config blobs and
// checks them against forbidden domains/strings even when the outer binary
// carries the configuration encoded (so plaintext substring scans miss it).
func embeddedConfigChecks(data []byte, spec Spec) []Check {
	type embedded struct {
		ServerURL    string `json:"server_url"`
		ListenerID   string `json:"listener_id"`
		ImplantUUID  string `json:"implant_uuid"`
		PrivateKey   string `json:"private_key"`
		PublicKey    string `json:"server_public_key"`
		EndpointURLs []struct {
			URL string `json:"url"`
		} `json:"endpoints"`
		Edge struct {
			GateKey  string `json:"gate_key"`
			Profiles []struct {
				Spec struct {
					Hosts []string `json:"hosts"`
					Paths []string `json:"paths"`
				} `json:"spec"`
			} `json:"profiles"`
		} `json:"edge"`
	}
	var b64Hits []map[string]any
	// Scan every JSON-ish base64 blob that starts with {" or decodes to JSON.
	candidates := []string{}
	// Find long base64 runs in the binary (config blobs are typically >200B).
	re := regexp.MustCompile(`[A-Za-z0-9+/]{120,}={0,2}`)
	for _, tok := range re.FindAll(data, 64) {
		s := string(tok)
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		}
		if err != nil || len(decoded) < 32 || !bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("{")) {
			continue
		}
		candidates = append(candidates, string(decoded))
	}
	// Also look for literal embeddedConfigB64 strings in test/fake binaries.
	for _, tok := range re.FindAll(data, 32) {
		s := string(tok)
		if decoded, err := base64.StdEncoding.DecodeString(s); err == nil && len(decoded) > 0 {
			trimmed := bytes.TrimSpace(decoded)
			if bytes.HasPrefix(trimmed, []byte("{")) && !bytes.Contains(bytes.Join(blockedBytes(candidates), nil), trimmed) {
				candidates = append(candidates, string(trimmed))
			}
		}
	}
	for _, raw := range candidates {
		var cfg embedded
		if json.Unmarshal([]byte(raw), &cfg) != nil {
			continue
		}
		urls := []string{cfg.ServerURL}
		for _, e := range cfg.EndpointURLs {
			urls = append(urls, e.URL)
		}
		for _, p := range cfg.Edge.Profiles {
			urls = append(urls, p.Spec.Hosts...)
		}
		joined := strings.ToLower(strings.Join(urls, " "))
		for _, domain := range spec.Hygiene.ForbiddenDomains {
			domain = strings.ToLower(strings.TrimSpace(domain))
			if domain == "" {
				continue
			}
			if strings.Contains(joined, domain) {
				b64Hits = append(b64Hits, map[string]any{"pattern": domain, "source": "embedded_config"})
			}
		}
		for _, needle := range spec.Hygiene.ForbiddenStrings {
			if needle == "" {
				continue
			}
			if strings.Contains(raw, needle) {
				b64Hits = append(b64Hits, map[string]any{"pattern": needle, "source": "embedded_config"})
			}
		}
		// Flag plaintext private key material leaking in embedded config.
		if cfg.PrivateKey != "" {
			if keyBytes, err := base64.StdEncoding.DecodeString(cfg.PrivateKey); err == nil && len(keyBytes) > 0 {
				if idx := bytes.Index(data, []byte(cfg.PrivateKey)); idx >= 0 {
					b64Hits = append(b64Hits, map[string]any{"pattern": "private_key_base64", "offset": idx, "source": "embedded_config"})
				}
			}
		}
	}
	if len(b64Hits) > 0 {
		return []Check{{ID: "preflight.embedded_config", Status: "FAIL",
			Detail: fmt.Sprintf("%d embedded config hygiene violation(s)", len(b64Hits)), Evidence: map[string]any{"matches": b64Hits}}}
	}
	return []Check{{ID: "preflight.embedded_config", Status: "PASS",
		Detail: fmt.Sprintf("scanned %d embedded base64 config blob(s)", len(candidates))}}
}

func blockedBytes(list []string) [][]byte {
	out := make([][]byte, len(list))
	for i, s := range list {
		out[i] = []byte(s)
	}
	return out
}

func binaryStructureChecks(data []byte) []Check {
	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{0x7f, 'E', 'L', 'F'}):
		f, err := elf.NewFile(bytes.NewReader(data))
		if err != nil {
			return []Check{{ID: "preflight.binary_structure", Status: "FAIL", Detail: "ELF parse failed: " + err.Error()}}
		}
		defer f.Close()
		maxEnt := 0.0
		var maxName string
		rwx := []string{}
		suspicious := []string{}
		for _, sec := range f.Sections {
			if sec.Type == elf.SHT_NULL || sec.Type == elf.SHT_NOBITS {
				continue
			}
			if sec.Flags&elf.SHF_WRITE != 0 && sec.Flags&elf.SHF_EXECINSTR != 0 {
				rwx = append(rwx, sec.Name)
			}
			lower := strings.ToLower(sec.Name)
			if strings.Contains(lower, "upx") || strings.Contains(lower, "packed") {
				suspicious = append(suspicious, sec.Name)
			}
			if sec.Size >= 4096 {
				if raw, err := sec.Data(); err == nil {
					if e := entropy(raw); e > maxEnt {
						maxEnt, maxName = e, sec.Name
					}
				}
			}
		}
		return sectionChecks("ELF", rwx, suspicious, maxEnt, maxName)
	case len(data) >= 2 && data[0] == 'M' && data[1] == 'Z':
		f, err := pe.NewFile(bytes.NewReader(data))
		if err != nil {
			return []Check{{ID: "preflight.binary_structure", Status: "FAIL", Detail: "PE parse failed: " + err.Error()}}
		}
		defer f.Close()
		maxEnt := 0.0
		var maxName string
		rwx := []string{}
		suspicious := []string{}
		for _, sec := range f.Sections {
			// IMAGE_SCN_MEM_WRITE 0x80000000, IMAGE_SCN_MEM_EXECUTE 0x20000000.
			if sec.Characteristics&0x80000000 != 0 && sec.Characteristics&0x20000000 != 0 {
				rwx = append(rwx, sec.Name)
			}
			lower := strings.ToLower(sec.Name)
			if strings.Contains(lower, "upx") || strings.Contains(lower, "packed") {
				suspicious = append(suspicious, sec.Name)
			}
			if sec.Size >= 4096 {
				if raw, err := sec.Data(); err == nil {
					if e := entropy(raw); e > maxEnt {
						maxEnt, maxName = e, sec.Name
					}
				}
			}
		}
		return sectionChecks("PE", rwx, suspicious, maxEnt, maxName)
	default:
		return []Check{{ID: "preflight.binary_structure", Status: "SKIPPED",
			Detail: "unrecognized executable format; section checks skipped"}}
	}
}

func sectionChecks(format string, rwx, suspicious []string, maxEnt float64, maxName string) []Check {
	var checks []Check
	if len(rwx) > 0 {
		checks = append(checks, Check{ID: "preflight.rwx_section", Status: "FAIL",
			Detail: fmt.Sprintf("%s has writable+executable section(s)", format), Evidence: map[string]any{"sections": rwx}})
	} else {
		checks = append(checks, Check{ID: "preflight.rwx_section", Status: "PASS",
			Detail: fmt.Sprintf("%s has no RWX section", format)})
	}
	if len(suspicious) > 0 {
		checks = append(checks, Check{ID: "preflight.section_names", Status: "FAIL",
			Detail: "suspicious packer-like section name(s)", Evidence: map[string]any{"sections": suspicious}})
	} else {
		checks = append(checks, Check{ID: "preflight.section_names", Status: "PASS",
			Detail: "section names look conventional"})
	}
	evidence := map[string]any{"format": format, "max_entropy": math.Round(maxEnt*1000) / 1000, "section": maxName}
	switch {
	case maxEnt > 7.5:
		checks = append(checks, Check{ID: "preflight.entropy", Status: "WARN",
			Detail: fmt.Sprintf("high section entropy %.2f in %s", maxEnt, maxName), Evidence: evidence})
	case maxEnt > 7.2:
		checks = append(checks, Check{ID: "preflight.entropy", Status: "WARN",
			Detail: fmt.Sprintf("elevated section entropy %.2f in %s", maxEnt, maxName), Evidence: evidence})
	default:
		checks = append(checks, Check{ID: "preflight.entropy", Status: "PASS",
			Detail: fmt.Sprintf("max section entropy %.2f in %s", maxEnt, maxName), Evidence: evidence})
	}
	return checks
}

// yaraPreflightChecks evaluates the configured private YARA-subset rules
// against the raw artifact bytes.
func yaraPreflightChecks(data []byte, spec Spec) []Check {
	if len(spec.Hygiene.YaraRules) == 0 {
		return []Check{{ID: "preflight.yara", Status: "PASS", Detail: "no private YARA rules configured"}}
	}
	rules, err := CompileYaraRules(spec.Hygiene.YaraRules)
	if err != nil {
		return []Check{{ID: "preflight.yara", Status: "FAIL", Detail: "YARA rules invalid: " + err.Error()}}
	}
	matches := EvalYaraRules(rules, data)
	fails, warns := []map[string]any{}, []map[string]any{}
	for _, m := range matches {
		item := map[string]any{"rule": m.Rule, "severity": m.Severity, "matched_strings": m.Strings}
		if m.Severity == "warn" {
			warns = append(warns, item)
		} else {
			fails = append(fails, item)
		}
	}
	switch {
	case len(fails) > 0:
		return []Check{{ID: "preflight.yara", Status: "FAIL",
			Detail:   fmt.Sprintf("%d private YARA rule(s) matched", len(fails)),
			Evidence: map[string]any{"matches": fails, "warnings": warns}}}
	case len(warns) > 0:
		return []Check{{ID: "preflight.yara", Status: "WARN",
			Detail:   fmt.Sprintf("%d warning YARA rule(s) matched", len(warns)),
			Evidence: map[string]any{"matches": warns}}}
	default:
		return []Check{{ID: "preflight.yara", Status: "PASS",
			Detail: fmt.Sprintf("%d private YARA rule(s) clean", len(rules))}}
	}
}
