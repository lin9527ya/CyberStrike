//go:build linux

package main

import (
	"context"
	"strings"
)

func firewallEnumPlatform(ctx context.Context, maxItems int) (capabilityResult, error) {
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	type firewallFile struct {
		path   string
		source string
		kind   string
	}
	files := []firewallFile{
		{"/etc/iptables/rules.v4", "iptables", "iptables"},
		{"/etc/iptables/rules.v6", "iptables", "iptables"},
		{"/etc/sysconfig/iptables", "iptables", "iptables"},
		{"/etc/sysconfig/ip6tables", "iptables", "iptables"},
		{"/etc/ufw/user.rules", "ufw", "iptables"},
		{"/etc/ufw/user6.rules", "ufw", "iptables"},
		{"/etc/nftables.conf", "nftables", "nftables"},
	}
	var sources []string
	var rules []firewallRule
	for _, f := range files {
		data, ok := readSoftwareFile(f.path)
		if !ok {
			continue
		}
		sources = append(sources, f.source)
		text := string(data)
		if strings.HasPrefix(f.path, "/etc/ufw/") {
			// user.rules embeds a commented tuple header before each -A rule.
			rules = append(rules, parseIptablesFirewall(text, f.source)...)
		} else if f.kind == "nftables" {
			rules = append(rules, parseNftablesFirewall(text)...)
		} else {
			rules = append(rules, parseIptablesFirewall(text, f.source)...)
		}
	}
	return firewallEnumResult("linux", sources, rules, maxItems)
}
