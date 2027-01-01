//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10PamEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 pam enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-pam")

	if out, err := e.ctl("run", sessionID, "linux.pam_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.pam_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.pam_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("pam_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"rules"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("pam_enum result missing %q:\n%s", want, detail)
		}
	}
	if entries, err := os.ReadDir("/etc/pam.d"); err == nil {
		hasRegular := false
		for _, ent := range entries {
			if !ent.IsDir() {
				hasRegular = true
				break
			}
		}
		if hasRegular && !strings.Contains(detail, `"pam_d"`) {
			t.Fatalf("pam_enum result missing pam_d source:\n%s", detail)
		}
	}
}
