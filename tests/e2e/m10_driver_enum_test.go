//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10DriverEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 driver enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-driver")

	if out, err := e.ctl("run", sessionID, "linux.driver_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.driver_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.driver_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("driver_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"drivers"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("driver_enum result missing %q:\n%s", want, detail)
		}
	}
	if _, err := os.Stat("/proc/modules"); err == nil {
		if !strings.Contains(detail, `"proc_modules"`) {
			t.Fatalf("driver_enum result missing proc_modules source:\n%s", detail)
		}
	} else if !strings.Contains(detail, `"count": 0`) {
		t.Fatalf("host has no /proc/modules but result is not empty:\n%s", detail)
	}
}
