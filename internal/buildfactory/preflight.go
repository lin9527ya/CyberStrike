package buildfactory

import (
	"bytes"
	"debug/elf"
	"debug/pe"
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
	checks = append(checks, binaryStructureChecks(data)...)
	return checks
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
