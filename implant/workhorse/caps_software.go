package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	softwareEnumDefaultMax = 64
	softwareEnumMaxItems   = 512
	softwareEnumMaxFile    = 16 << 20
)

type softwarePackage struct {
	Name      string
	Version   string
	Publisher string
	Arch      string
	Source    string
}

func clipText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func dpkgStatusInstalled(status string) bool {
	fields := strings.Fields(status)
	return len(fields) >= 3 && fields[0] == "install" && fields[len(fields)-1] == "installed"
}

func parseDpkgStatus(text string) []softwarePackage {
	var out []softwarePackage
	var name, version, arch, maintainer, status string
	reset := func() {
		name, version, arch, maintainer, status = "", "", "", "", ""
	}
	flush := func() {
		if name != "" && dpkgStatusInstalled(status) {
			out = append(out, softwarePackage{
				Name:      clipText(name, 256),
				Version:   clipText(version, 128),
				Publisher: clipText(maintainer, 256),
				Arch:      clipText(arch, 64),
				Source:    "dpkg",
			})
		}
		reset()
	}
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Package":
			name = val
		case "Version":
			version = val
		case "Architecture":
			arch = val
		case "Maintainer":
			maintainer = val
		case "Status":
			status = val
		}
	}
	flush()
	return out
}

func parseApkInstalled(text string) []softwarePackage {
	var out []softwarePackage
	var name, version, arch, maintainer string
	reset := func() { name, version, arch, maintainer = "", "", "", "" }
	flush := func() {
		if name != "" {
			out = append(out, softwarePackage{
				Name:      clipText(name, 256),
				Version:   clipText(version, 128),
				Publisher: clipText(maintainer, 256),
				Arch:      clipText(arch, 64),
				Source:    "apk",
			})
		}
		reset()
	}
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			name = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "V:"):
			version = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "A:"):
			arch = strings.TrimSpace(line[2:])
		case strings.HasPrefix(line, "m:"):
			maintainer = strings.TrimSpace(line[2:])
		}
	}
	flush()
	return out
}

func finalizeSoftwarePackages(sources []string, packages []softwarePackage, maxItems int) map[string]any {
	cleanSources := make([]string, 0, len(sources))
	seenSources := map[string]bool{}
	for _, s := range sources {
		s = clipText(s, 32)
		if s != "" && !seenSources[s] {
			seenSources[s] = true
			cleanSources = append(cleanSources, s)
		}
	}
	sort.Strings(cleanSources)
	cleaned := make([]softwarePackage, 0, len(packages))
	for _, p := range packages {
		p.Name = clipText(p.Name, 256)
		p.Version = clipText(p.Version, 128)
		p.Publisher = clipText(p.Publisher, 256)
		p.Arch = clipText(p.Arch, 64)
		p.Source = clipText(p.Source, 32)
		if p.Name == "" {
			continue
		}
		cleaned = append(cleaned, p)
	}
	sort.Slice(cleaned, func(i, j int) bool {
		a, b := cleaned[i], cleaned[j]
		al, bl := strings.ToLower(a.Name), strings.ToLower(b.Name)
		if al != bl {
			return al < bl
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.Publisher < b.Publisher
	})
	dedup := make([]softwarePackage, 0, len(cleaned))
	for _, p := range cleaned {
		if len(dedup) > 0 && dedup[len(dedup)-1] == p {
			continue
		}
		dedup = append(dedup, p)
	}
	truncated := false
	if len(dedup) > maxItems {
		truncated = true
		dedup = dedup[:maxItems]
	}
	out := make([]map[string]any, 0, len(dedup))
	for _, p := range dedup {
		out = append(out, map[string]any{
			"name":      p.Name,
			"version":   p.Version,
			"publisher": p.Publisher,
			"arch":      p.Arch,
			"source":    p.Source,
		})
	}
	return map[string]any{
		"sources":   cleanSources,
		"count":     len(out),
		"truncated": truncated,
		"packages":  out,
	}
}

func softwareEnumResult(osName string, sources []string, packages []softwarePackage, maxItems int) (capabilityResult, error) {
	result := finalizeSoftwarePackages(sources, packages, maxItems)
	result["supported"] = true
	result["os"] = osName
	return bytesPayloadResult("software_enum", result)
}

func runSoftwareEnum(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	allowed := map[string]bool{"max_items": true}
	for key := range params {
		if !allowed[key] {
			return capabilityResult{}, fmt.Errorf("%w: unknown param %q", errInvalidParams, key)
		}
	}
	maxItems, err := int64Param(params, "max_items", softwareEnumDefaultMax)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxItems < 1 || maxItems > softwareEnumMaxItems {
		return capabilityResult{}, fmt.Errorf("%w: max_items must be in [1,%d]", errInvalidParams, softwareEnumMaxItems)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return softwareEnumPlatform(ctx, int(maxItems))
}
