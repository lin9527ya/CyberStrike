package capability

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxScanPorts = 64
	MaxScanHosts = 64
)

// ParsePortSpec parses a comma-separated list of ports and inclusive ranges
// such as "22,80,443,8000-8010". It returns sorted unique ports and rejects
// oversized or out-of-range specifications.
func ParsePortSpec(spec string) ([]uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("ports is required")
	}
	seen := map[uint16]bool{}
	for _, rawToken := range strings.Split(spec, ",") {
		token := strings.TrimSpace(rawToken)
		if token == "" {
			return nil, fmt.Errorf("ports contains an empty token")
		}
		var lo, hi uint64
		var err error
		if strings.Contains(token, "-") {
			parts := strings.SplitN(token, "-", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
			lo, err = strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 16)
			if err != nil || lo < 1 {
				return nil, fmt.Errorf("invalid port range start in %q", token)
			}
			hi, err = strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 16)
			if err != nil || hi < lo {
				return nil, fmt.Errorf("invalid port range end in %q", token)
			}
		} else {
			lo, err = strconv.ParseUint(token, 10, 16)
			if err != nil || lo < 1 {
				return nil, fmt.Errorf("invalid port %q", token)
			}
			hi = lo
		}
		for p := lo; p <= hi; p++ {
			if len(seen) >= MaxScanPorts {
				return nil, fmt.Errorf("too many ports (max %d)", MaxScanPorts)
			}
			seen[uint16(p)] = true
		}
	}
	if len(seen) == 0 {
		return nil, fmt.Errorf("ports is required")
	}
	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// ExpandScanTargets expands a single IP or bounded CIDR prefix into at most
// maxHosts deterministic address strings. Very wide prefixes are rejected so a
// typo cannot trigger an unbounded scan; /16+ IPv4 and /112+ IPv6 are accepted.
func ExpandScanTargets(cidr string, maxHosts int) ([]string, error) {
	raw := strings.TrimSpace(cidr)
	if raw == "" {
		return nil, fmt.Errorf("cidr is required")
	}
	if maxHosts <= 0 {
		maxHosts = 16
	}
	if maxHosts > MaxScanHosts {
		return nil, fmt.Errorf("max_hosts must be <= %d", MaxScanHosts)
	}
	if strings.Contains(raw, "/") {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
		}
		addr := prefix.Addr()
		ones := prefix.Bits()
		if addr.Is4() && ones < 16 {
			return nil, fmt.Errorf("IPv4 prefix %s is too wide (minimum /16)", raw)
		}
		if addr.Is6() && ones < 112 {
			return nil, fmt.Errorf("IPv6 prefix %s is too wide (minimum /112)", raw)
		}
		out := make([]string, 0, maxHosts)
		cur := prefix.Masked().Addr()
		for len(out) < maxHosts && cur.IsValid() && prefix.Contains(cur) {
			out = append(out, cur.String())
			cur = cur.Next()
		}
		return out, nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid cidr/IP %q: %w", cidr, err)
	}
	return []string{addr.String()}, nil
}
