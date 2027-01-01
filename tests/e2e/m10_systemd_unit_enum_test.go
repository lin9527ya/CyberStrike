//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10SystemdUnitEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 systemd unit enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-systemd")

	if out, err := e.ctl("run", sessionID, "linux.systemd_unit_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.systemd_unit_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.systemd_unit_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("systemd_unit_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"units"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("systemd_unit_enum result missing %q:\n%s", want, detail)
		}
	}
	units := 0
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
			units += len(entries)
		}
	}
	if units > 0 {
		if !strings.Contains(detail, `"usr_lib"`) && !strings.Contains(detail, `"etc"`) && !strings.Contains(detail, `"lib"`) {
			t.Fatalf("systemd_unit_enum result missing unit source:\n%s", detail)
		}
	}
}
