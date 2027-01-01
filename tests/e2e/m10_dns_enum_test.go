//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10DNSEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 dns enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-dns")

	if out, err := e.ctl("run", sessionID, "linux.dns_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.dns_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.dns_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("dns_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"nameservers"`, `"search_domains"`, `"options"`, `"hosts"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("dns_enum result missing %q:\n%s", want, detail)
		}
	}
	checks := 0
	if _, err := os.Stat("/etc/hosts"); err == nil {
		checks++
		if !strings.Contains(detail, `"hosts_file"`) {
			t.Fatalf("dns_enum result missing hosts_file source:\n%s", detail)
		}
	}
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		checks++
		if !strings.Contains(detail, `"resolv_conf"`) {
			t.Fatalf("dns_enum result missing resolv_conf source:\n%s", detail)
		}
	}
	if checks == 0 && !strings.Contains(detail, `"count": 0`) {
		t.Fatalf("host has no hosts/resolv files but result is not empty:\n%s", detail)
	}
}
