package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	shareEnumDefaultMax = 64
	shareEnumMaxItems   = 512
)

type shareEntry struct {
	Source   string
	Name     string
	Path     string
	Comment  string
	Type     string
	Protocol string
	Access   string
	Clients  string
	Options  string
	Enabled  bool
}

func shareBoolValue(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yes", "true", "1", "on":
		return true, true
	case "no", "false", "0", "off":
		return false, true
	}
	return false, false
}

func parseSambaShares(text string) []shareEntry {
	var out []shareEntry
	var cur *shareEntry
	flush := func() {
		if cur != nil && cur.Name != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flush()
			name := strings.TrimSpace(line[1 : len(line)-1])
			if name == "" || strings.EqualFold(name, "global") {
				continue
			}
			cur = &shareEntry{
				Source:   "samba",
				Name:     name,
				Type:     "disk",
				Protocol: "smb",
				Access:   "ro",
				Enabled:  true,
			}
			continue
		}
		if cur == nil {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "path":
			cur.Path = val
		case "comment":
			cur.Comment = val
		case "read only":
			if b, ok := shareBoolValue(val); ok {
				if b {
					cur.Access = "ro"
				} else {
					cur.Access = "rw"
				}
			}
		case "writable", "writeable":
			if b, ok := shareBoolValue(val); ok {
				if b {
					cur.Access = "rw"
				} else {
					cur.Access = "ro"
				}
			}
		case "printable", "printer":
			if b, ok := shareBoolValue(val); ok && b {
				cur.Type = "print"
			}
		case "available":
			if b, ok := shareBoolValue(val); ok {
				cur.Enabled = b
			}
		}
	}
	flush()
	return out
}

func shareNFSAccess(options string) string {
	for _, opt := range strings.Split(options, ",") {
		if strings.EqualFold(strings.TrimSpace(opt), "rw") {
			return "rw"
		}
	}
	return "ro"
}

func parseNFSExports(text string) []shareEntry {
	var out []shareEntry
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		path := strings.Trim(fields[0], `"'`)
		if path == "" || !strings.HasPrefix(path, "/") {
			continue
		}
		for _, spec := range fields[1:] {
			client := spec
			options := ""
			if idx := strings.Index(spec, "("); idx >= 0 {
				client = spec[:idx]
				options = strings.TrimSuffix(spec[idx+1:], ")")
			}
			client = strings.Trim(client, `"'`)
			if client == "" {
				continue
			}
			out = append(out, shareEntry{
				Source:   "nfs",
				Name:     path,
				Path:     path,
				Type:     "export",
				Protocol: "nfs",
				Access:   shareNFSAccess(options),
				Clients:  client,
				Options:  options,
				Enabled:  true,
			})
		}
	}
	return out
}

func finalizeShares(sources []string, shares []shareEntry, maxItems int) map[string]any {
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
	cleaned := make([]shareEntry, 0, len(shares))
	for _, s := range shares {
		s.Source = clipText(s.Source, 32)
		s.Name = clipText(s.Name, 256)
		s.Path = clipText(s.Path, 512)
		s.Comment = clipText(s.Comment, 256)
		s.Type = clipText(s.Type, 16)
		s.Protocol = clipText(s.Protocol, 16)
		s.Access = clipText(s.Access, 16)
		s.Clients = clipText(s.Clients, 256)
		s.Options = clipText(s.Options, 256)
		if s.Type == "" {
			s.Type = "disk"
		}
		if s.Protocol == "" {
			s.Protocol = "smb"
		}
		if s.Access == "" {
			s.Access = "unknown"
		}
		if s.Name == "" && s.Path == "" {
			continue
		}
		cleaned = append(cleaned, s)
	}
	sort.SliceStable(cleaned, func(i, j int) bool {
		a, b := cleaned[i], cleaned[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Access != b.Access {
			return a.Access < b.Access
		}
		if a.Clients != b.Clients {
			return a.Clients < b.Clients
		}
		if a.Options != b.Options {
			return a.Options < b.Options
		}
		if a.Comment != b.Comment {
			return a.Comment < b.Comment
		}
		if a.Enabled != b.Enabled {
			return !a.Enabled
		}
		return false
	})
	dedup := make([]shareEntry, 0, len(cleaned))
	for _, s := range cleaned {
		if len(dedup) > 0 && dedup[len(dedup)-1] == s {
			continue
		}
		dedup = append(dedup, s)
	}
	truncated := false
	if len(dedup) > maxItems {
		truncated = true
		dedup = dedup[:maxItems]
	}
	out := make([]map[string]any, 0, len(dedup))
	for _, s := range dedup {
		out = append(out, map[string]any{
			"source":   s.Source,
			"name":     s.Name,
			"path":     s.Path,
			"comment":  s.Comment,
			"type":     s.Type,
			"protocol": s.Protocol,
			"access":   s.Access,
			"clients":  s.Clients,
			"options":  s.Options,
			"enabled":  s.Enabled,
		})
	}
	return map[string]any{
		"sources":   cleanSources,
		"count":     len(out),
		"truncated": truncated,
		"shares":    out,
	}
}

func shareEnumResult(osName string, sources []string, shares []shareEntry, maxItems int) (capabilityResult, error) {
	result := finalizeShares(sources, shares, maxItems)
	result["supported"] = true
	result["os"] = osName
	return bytesPayloadResult("share_enum", result)
}

func runShareEnum(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	allowed := map[string]bool{"max_items": true}
	for key := range params {
		if !allowed[key] {
			return capabilityResult{}, fmt.Errorf("%w: unknown param %q", errInvalidParams, key)
		}
	}
	maxItems, err := int64Param(params, "max_items", shareEnumDefaultMax)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxItems < 1 || maxItems > shareEnumMaxItems {
		return capabilityResult{}, fmt.Errorf("%w: max_items must be in [1,%d]", errInvalidParams, shareEnumMaxItems)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return shareEnumPlatform(ctx, int(maxItems))
}
