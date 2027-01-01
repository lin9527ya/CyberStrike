//go:build linux

package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM10ShareEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 share enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-share")

	if out, err := e.ctl("run", sessionID, "linux.share_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.share_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.share_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("share_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"shares"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("share_enum result missing %q:\n%s", want, detail)
		}
	}
	// Real host share configuration files should be reflected when present.
	checks := 0
	if _, err := os.Stat("/etc/samba/smb.conf"); err == nil {
		checks++
		if !strings.Contains(detail, `"samba"`) {
			t.Fatalf("share_enum result missing samba source:\n%s", detail)
		}
	}
	if _, err := os.Stat("/etc/exports"); err == nil {
		checks++
		if !strings.Contains(detail, `"nfs"`) {
			t.Fatalf("share_enum result missing nfs source:\n%s", detail)
		}
	}
	if entries, err := os.ReadDir("/etc/exports.d"); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".exports") {
				continue
			}
			if _, err := os.Stat(filepath.Join("/etc/exports.d", entry.Name())); err != nil {
				continue
			}
			checks++
			if !strings.Contains(detail, `"nfs"`) {
				t.Fatalf("share_enum result missing nfs source for exports.d:\n%s", detail)
			}
		}
	}
	if checks == 0 && !strings.Contains(detail, `"count": 0`) {
		t.Fatalf("host has no share configuration files but result is not empty:\n%s", detail)
	}
}
