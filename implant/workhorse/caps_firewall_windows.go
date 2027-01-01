//go:build windows

package main

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func firewallEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	var sources []string
	var rules []firewallRule
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`,
		registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if err == nil {
		sources = append(sources, "windows_firewall")
		names, _ := k.ReadValueNames(-1)
		for _, name := range names {
			if err := ctx.Err(); err != nil {
				_ = k.Close()
				return capabilityResult{}, err
			}
			raw, _, verr := k.GetStringValue(name)
			if verr != nil || strings.TrimSpace(raw) == "" {
				continue
			}
			if rule, ok := parseWindowsFirewallRule(name, raw); ok {
				rules = append(rules, rule)
			}
			if len(rules) > 8192 {
				break
			}
		}
		_ = k.Close()
	}
	return firewallEnumResult("windows", sources, rules, maxItems)
}
