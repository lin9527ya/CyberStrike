//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10ContainerEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 container enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-container")

	if out, err := e.ctl("run", sessionID, "linux.container_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.container_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.container_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("container_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"containerized"`, `"indicators"`, `"sockets"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("container_enum result missing %q:\n%s", want, detail)
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil && !strings.Contains(detail, `"dockerenv"`) {
		t.Fatalf("container_enum result missing dockerenv indicator:\n%s", detail)
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil && !strings.Contains(detail, `"containerenv"`) {
		t.Fatalf("container_enum result missing containerenv indicator:\n%s", detail)
	}
}
