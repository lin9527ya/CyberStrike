//go:build linux

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func dirHasFileCaps(t *testing.T, dir string) bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	buf := make([]byte, 64)
	for _, ent := range entries {
		if !ent.Type().IsRegular() {
			continue
		}
		path := dir + "/" + ent.Name()
		if n, err := unix.Getxattr(path, "security.capability", buf); err == nil && n > 0 {
			return true
		}
	}
	return false
}

func TestM10FileCapEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 file cap enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-filecap")

	if out, err := e.ctl("run", sessionID, "linux.file_cap_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.file_cap_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.file_cap_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("file_cap_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"entries"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("file_cap_enum result missing %q:\n%s", want, detail)
		}
	}
	dirs := []struct{ source, dir string }{
		{"usr_bin", "/usr/bin"},
		{"usr_sbin", "/usr/sbin"},
		{"bin", "/bin"},
		{"sbin", "/sbin"},
		{"usr_local_bin", "/usr/local/bin"},
		{"usr_local_sbin", "/usr/local/sbin"},
	}
	seenDirs := map[string]bool{}
	for _, d := range dirs {
		canon, err := filepath.EvalSymlinks(d.dir)
		if err != nil || seenDirs[canon] {
			continue
		}
		seenDirs[canon] = true
		if dirHasFileCaps(t, d.dir) && !strings.Contains(detail, `"`+d.source+`"`) {
			t.Fatalf("file_cap_enum result missing source %q:\n%s", d.source, detail)
		}
	}
}
