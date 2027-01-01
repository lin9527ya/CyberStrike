package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const (
	firewallEnumDefaultMax = 64
	firewallEnumMaxItems   = 512
)

type firewallRule struct {
	Source    string
	Name      string
	Action    string
	Direction string
	Protocol  string
	Port      string
	Remote    string
	Enabled   bool
	Raw       string
}

func firewallNormalizeAction(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "accept", "allow":
		return "allow"
	case "drop", "block", "deny":
		return "deny"
	case "reject":
		return "reject"
	case "":
		return "unknown"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func firewallNormalizeProtocol(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "all", "any", "0", "256":
		return "any"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	case "58":
		return "icmpv6"
	default:
		return s
	}
}

func firewallNormalizePort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "any") {
		return "any"
	}
	return s
}

func firewallNormalizeRemote(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "any") {
		return "any"
	}
	return s
}

func firewallNormalizeDirection(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "in", "inbound", "input":
		return "in"
	case "out", "outbound", "output":
		return "out"
	default:
		return "any"
	}
}

func firewallDirectionFromChain(chain string) string {
	l := strings.ToLower(chain)
	if strings.Contains(l, "output") {
		return "out"
	}
	if strings.Contains(l, "input") {
		return "in"
	}
	return "any"
}

func parseIptablesFirewall(text, source string) []firewallRule {
	var rules []firewallRule
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if !strings.HasPrefix(line, "-A ") {
			continue
		}
		toks := strings.Fields(line)
		var chain, proto, remote, port, action string
		for i := 0; i < len(toks); i++ {
			switch toks[i] {
			case "-A":
				if i+1 < len(toks) {
					chain = toks[i+1]
					i++
				}
			case "-p":
				if i+1 < len(toks) {
					proto = toks[i+1]
					i++
				}
			case "-s":
				if i+1 < len(toks) {
					remote = toks[i+1]
					i++
				}
			case "--dport", "--dports", "--destination-port":
				if i+1 < len(toks) {
					port = toks[i+1]
					i++
				}
			case "-j", "--jump":
				if i+1 < len(toks) {
					action = toks[i+1]
					i++
				}
			case "-i", "-o", "-d", "-m", "--comment", "--state", "--ctstate", "--sport", "--sports", "--icmp-type", "--log-prefix", "--reject-with", "--limit", "--limit-burst":
				if i+1 < len(toks) {
					i++
				}
			}
		}
		if chain == "" {
			continue
		}
		rules = append(rules, firewallRule{
			Source:    source,
			Name:      chain,
			Action:    firewallNormalizeAction(action),
			Direction: firewallDirectionFromChain(chain),
			Protocol:  firewallNormalizeProtocol(proto),
			Port:      firewallNormalizePort(port),
			Remote:    firewallNormalizeRemote(remote),
			Enabled:   true,
			Raw:       line,
		})
	}
	return rules
}

func parseNftablesFirewall(text string) []firewallRule {
	var rules []firewallRule
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		toks := strings.Fields(line)
		if len(toks) < 2 {
			continue
		}
		last := strings.ToLower(toks[len(toks)-1])
		if last != "accept" && last != "drop" && last != "reject" {
			continue
		}
		proto, port, remote := "", "", ""
		for i := 0; i < len(toks); i++ {
			switch toks[i] {
			case "tcp", "udp", "icmp", "icmpv6":
				if proto == "" {
					proto = toks[i]
				}
			case "dport", "dports":
				if i+1 < len(toks) {
					port = toks[i+1]
					i++
				}
			case "saddr":
				if i+1 < len(toks) {
					remote = toks[i+1]
					i++
				}
			}
		}
		direction := "any"
		if strings.Contains(line, "iif") {
			direction = "in"
		} else if strings.Contains(line, "oif") {
			direction = "out"
		}
		rules = append(rules, firewallRule{
			Source:    "nftables",
			Name:      "nftables",
			Action:    firewallNormalizeAction(last),
			Direction: direction,
			Protocol:  firewallNormalizeProtocol(proto),
			Port:      firewallNormalizePort(port),
			Remote:    firewallNormalizeRemote(remote),
			Enabled:   true,
			Raw:       line,
		})
	}
	return rules
}

func parseWindowsFirewallRule(valueName, raw string) (firewallRule, bool) {
	fields := map[string]string{}
	for _, part := range strings.Split(raw, "|") {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "" {
			fields[key] = strings.TrimSpace(val)
		}
	}
	if len(fields) == 0 {
		return firewallRule{}, false
	}
	name := fields["name"]
	if name == "" {
		name = valueName
	}
	enabled := true
	if active, ok := fields["active"]; ok && strings.EqualFold(active, "FALSE") {
		enabled = false
	}
	return firewallRule{
		Source:    "windows_firewall",
		Name:      name,
		Action:    firewallNormalizeAction(fields["action"]),
		Direction: firewallNormalizeDirection(fields["dir"]),
		Protocol:  firewallNormalizeProtocol(fields["protocol"]),
		Port:      firewallNormalizePort(fields["lport"]),
		Remote:    firewallNormalizeRemote(fields["remoteaddress"]),
		Enabled:   enabled,
		Raw:       raw,
	}, true
}

func finalizeFirewallRules(sources []string, rules []firewallRule, maxItems int) map[string]any {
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
	cleaned := make([]firewallRule, 0, len(rules))
	for _, r := range rules {
		r.Source = clipText(r.Source, 32)
		r.Name = clipText(r.Name, 256)
		r.Action = clipText(r.Action, 32)
		r.Direction = clipText(r.Direction, 8)
		r.Protocol = clipText(r.Protocol, 32)
		r.Port = clipText(r.Port, 128)
		r.Remote = clipText(r.Remote, 256)
		r.Raw = clipText(r.Raw, 512)
		if r.Raw == "" && r.Name == "" {
			continue
		}
		cleaned = append(cleaned, r)
	}
	sort.Slice(cleaned, func(i, j int) bool {
		a, b := cleaned[i], cleaned[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Action != b.Action {
			return a.Action < b.Action
		}
		if a.Direction != b.Direction {
			return a.Direction < b.Direction
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Remote != b.Remote {
			return a.Remote < b.Remote
		}
		if a.Enabled != b.Enabled {
			return !a.Enabled
		}
		return a.Raw < b.Raw
	})
	dedup := make([]firewallRule, 0, len(cleaned))
	for _, r := range cleaned {
		if len(dedup) > 0 && dedup[len(dedup)-1] == r {
			continue
		}
		dedup = append(dedup, r)
	}
	truncated := false
	if len(dedup) > maxItems {
		truncated = true
		dedup = dedup[:maxItems]
	}
	out := make([]map[string]any, 0, len(dedup))
	for _, r := range dedup {
		out = append(out, map[string]any{
			"source":    r.Source,
			"name":      r.Name,
			"action":    r.Action,
			"direction": r.Direction,
			"protocol":  r.Protocol,
			"port":      r.Port,
			"remote":    r.Remote,
			"enabled":   r.Enabled,
			"raw":       r.Raw,
		})
	}
	return map[string]any{
		"sources":   cleanSources,
		"count":     len(out),
		"truncated": truncated,
		"rules":     out,
	}
}

func firewallEnumResult(osName string, sources []string, rules []firewallRule, maxItems int) (capabilityResult, error) {
	result := finalizeFirewallRules(sources, rules, maxItems)
	result["supported"] = true
	result["os"] = osName
	return bytesPayloadResult("firewall_enum", result)
}

func runFirewallEnum(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	allowed := map[string]bool{"max_items": true}
	for key := range params {
		if !allowed[key] {
			return capabilityResult{}, fmt.Errorf("%w: unknown param %q", errInvalidParams, key)
		}
	}
	maxItems, err := int64Param(params, "max_items", firewallEnumDefaultMax)
	if err != nil {
		return capabilityResult{}, err
	}
	if maxItems < 1 || maxItems > firewallEnumMaxItems {
		return capabilityResult{}, fmt.Errorf("%w: max_items must be in [1,%d]", errInvalidParams, firewallEnumMaxItems)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	return firewallEnumPlatform(ctx, int(maxItems))
}
