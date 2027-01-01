//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10SoftwareEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 software enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-software")

	if out, err := e.ctl("run", sessionID, "linux.software_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.software_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("software_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"packages"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("software_enum result missing %q:\n%s", want, detail)
		}
	}
	// Real host package databases should be reflected when present.
	checks := 0
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		checks++
		if !strings.Contains(detail, `"source": "dpkg"`) || !strings.Contains(detail, `"name": "bash"`) {
			t.Fatalf("dpkg software_enum result missing bash/dpkg:\n%s", detail)
		}
	}
	if _, err := os.Stat("/var/lib/apk/db/installed"); err == nil {
		checks++
		if !strings.Contains(detail, `"source": "apk"`) {
			t.Fatalf("apk software_enum result missing apk source:\n%s", detail)
		}
	}
	if checks == 0 {
		t.Fatalf("test host has neither dpkg nor apk status database:\n%s", detail)
	}
}
