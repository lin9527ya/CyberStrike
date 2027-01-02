//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func hasReadableSudoersContent(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 65536)
	n, _ := f.Read(buf)
	for _, line := range strings.Split(string(buf[:n]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || (strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#include")) {
			continue
		}
		return true
	}
	return false
}

func TestM10SudoersEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 sudoers enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-sudoers")

	if out, err := e.ctl("run", sessionID, "linux.sudoers_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.sudoers_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.sudoers_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("sudoers_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"entries"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("sudoers_enum result missing %q:\n%s", want, detail)
		}
	}
	if hasReadableSudoersContent("/etc/sudoers") && !strings.Contains(detail, `"sudoers"`) {
		t.Fatalf("sudoers_enum result missing sudoers source:\n%s", detail)
	}
}
