//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10SuidEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 suid enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-suid")

	if out, err := e.ctl("run", sessionID, "linux.suid_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.suid_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.suid_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("suid_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"entries"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("suid_enum result missing %q:\n%s", want, detail)
		}
	}
	hasSuid := false
	if entries, err := os.ReadDir("/usr/bin"); err == nil {
		for _, ent := range entries {
			if info, err := os.Lstat("/usr/bin/" + ent.Name()); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSetuid != 0 {
				hasSuid = true
				break
			}
		}
	}
	if hasSuid && !strings.Contains(detail, `"usr_bin"`) {
		t.Fatalf("suid_enum result missing usr_bin source:\n%s", detail)
	}
}
