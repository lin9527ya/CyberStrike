//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10SysctlEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 sysctl enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-sysctl")

	if out, err := e.ctl("run", sessionID, "linux.sysctl_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.sysctl_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.sysctl_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("sysctl_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"entries"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("sysctl_enum result missing %q:\n%s", want, detail)
		}
	}
	if entries, err := os.ReadDir("/proc/sys"); err == nil && len(entries) > 0 && !strings.Contains(detail, `"proc_sys"`) {
		t.Fatalf("sysctl_enum result missing proc_sys source:\n%s", detail)
	}
}
