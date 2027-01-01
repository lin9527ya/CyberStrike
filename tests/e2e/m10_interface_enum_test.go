//go:build linux

package e2e

import (
	"strings"
	"testing"
	"time"
)

func TestM10InterfaceEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 interface enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-interface")

	if out, err := e.ctl("run", sessionID, "linux.interface_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.interface_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.interface_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("interface_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"interfaces"`, `"count":`, `"getifaddrs"`, `"name": "lo"`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("interface_enum result missing %q:\n%s", want, detail)
		}
	}
}
