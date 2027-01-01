//go:build linux

package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestM10KernelConfigEnumCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 kernel config enum e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-kconfig")

	if out, err := e.ctl("run", sessionID, "linux.kernel_config_enum", "--params-json", `{"max_items":0}`); err == nil {
		t.Fatalf("invalid max_items accepted:\n%s", out)
	}
	if out, err := e.ctl("run", sessionID, "linux.kernel_config_enum", "--params-json", `{"unknown":1}`); err == nil {
		t.Fatalf("unknown param accepted:\n%s", out)
	}
	out := e.mustCtl("run", sessionID, "linux.kernel_config_enum", "--params-json", `{"max_items":32}`)
	if strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("kernel_config_enum is low-noise and should not require approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{`"supported": true`, `"os": "linux"`, `"sources"`, `"entries"`, `"count":`} {
		if !strings.Contains(detail, want) {
			t.Fatalf("kernel_config_enum result missing %q:\n%s", want, detail)
		}
	}
	hasConfig := false
	if _, err := os.Stat("/proc/config.gz"); err == nil {
		hasConfig = true
	}
	if entries, err := os.ReadDir("/boot"); err == nil {
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), "config") && !ent.IsDir() {
				hasConfig = true
				break
			}
		}
	}
	if hasConfig && !strings.Contains(detail, `"proc_config_gz"`) && !strings.Contains(detail, `"boot_config"`) {
		t.Fatalf("kernel_config_enum result missing config source:\n%s", detail)
	}
}
