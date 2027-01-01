//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10ModuleEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 module enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-module")

	if out, err := e.ctl("run", sessionID, "linux.module_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.module_enum", "--params-json", `{"pid":-1}`); err == nil {
		t.Fatalf("invalid pid accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.module_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.module_enum", "--params-json", `{"pid":0,"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("module_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"pid"`, `"sources"`, `"modules"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("module_enum result missing %q:\n%s", want, detail)
		}
	}
	if _, err := os.Stat("/proc/self/maps"); err == nil {
		if !strings.Contains(detail, `"proc_maps"`) {
			t.Fatalf("module_enum result missing proc_maps source:\n%s", detail)
		}
	} else if !strings.Contains(detail, `"count": 0`) {
		t.Fatalf("host has no /proc maps but result is not empty:\n%s", detail)
	}
}
