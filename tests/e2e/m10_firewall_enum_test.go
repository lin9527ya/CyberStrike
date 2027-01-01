//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10FirewallEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 firewall enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-firewall")

	if out, err := e.ctl("run", sessionID, "linux.firewall_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.firewall_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.firewall_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("firewall_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"rules"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("firewall_enum result missing %q:\n%s", want, detail)
		}
	}
	// Real host firewall configuration files should be reflected when present.
	files := []struct {
		path   string
		source string
	}{
		{"/etc/iptables/rules.v4", "iptables"},
		{"/etc/iptables/rules.v6", "iptables"},
		{"/etc/sysconfig/iptables", "iptables"},
		{"/etc/sysconfig/ip6tables", "iptables"},
		{"/etc/ufw/user.rules", "ufw"},
		{"/etc/ufw/user6.rules", "ufw"},
		{"/etc/nftables.conf", "nftables"},
	}
	checks := 0
	for _, f := range files {
		if _, err := os.Stat(f.path); err != nil {
			continue
		}
		checks++
		if !strings.Contains(detail, `"`+f.source+`"`) {
			t.Fatalf("firewall_enum result missing source %q for %s:\n%s", f.source, f.path, detail)
		}
	}
	if checks == 0 && !strings.Contains(detail, `"count": 0`) {
		t.Fatalf("host has no firewall config files but result is not empty:\n%s", detail)
	}
}
