//go:build linux

package e2e

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

func TestM10ModuleRepositoryDispatch(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 module dispatch e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-module-dispatch")

	prog, _, err := bytecode.Compile(`function main(params) { return params.x + 1; }`)
	if err != nil {
		t.Fatalf("compile bytecode module: %v", err)
	}
	artifact, err := prog.Encode()
	if err != nil {
		t.Fatalf("encode bytecode module: %v", err)
	}
	artifactPath := filepath.Join(e.dir, "module.csb")
	if err := os.WriteFile(artifactPath, artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(e.dir, "module.json")
	manifest := `{"version":"1.0.0","unit_kind":"bytecode","entrypoint":"go","capability_ids":["linux.bytecode"],"os":["linux"],"arch":["amd64"],"ai_allowed":true}`
	if err := os.WriteFile(manifestPath, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}

	pubOut := e.mustCtl("module", "publish", "--name", "e2e-bytecode-dispatch",
		"--manifest", manifestPath, "--artifact", artifactPath)
	pkgID := ""
	fields := strings.Fields(pubOut)
	for i, f := range fields {
		if f == "package" && i+1 < len(fields) {
			pkgID = fields[i+1]
			break
		}
	}
	if pkgID == "" {
		t.Fatalf("could not parse package id from publish output:\n%s", pubOut)
	}
	listOut := e.mustCtl("module", "list", "--query", "e2e-bytecode-dispatch")
	if !strings.Contains(listOut, pkgID) || !strings.Contains(listOut, "bytecode") {
		t.Fatalf("module list missing published package:\n%s", listOut)
	}
	if strings.Contains(listOut, base64.StdEncoding.EncodeToString(artifact)) {
		t.Fatalf("module list leaked artifact bytes:\n%s", listOut)
	}

	// Bytecode dispatch is low-noise and commits through the normal task
	// lifecycle without approval; the Workhorse loads the repository artifact
	// as inline task parameters and returns structured VM output.
	runOut := e.mustCtl("module", "run", pkgID, "--session", sessionID,
		"--params", `{"x":41}`, "--max-steps", "1000", "--wait", "--timeout", "25s")
	if !strings.Contains(runOut, "COMMITTED") {
		t.Fatalf("module dispatch task did not commit:\n%s", runOut)
	}
	if !strings.Contains(runOut, `"value"`) || !strings.Contains(runOut, "42") {
		t.Fatalf("module dispatch result missing VM value 42:\n%s", runOut)
	}
	taskID := m4ParseTaskID(t, runOut)

	// Request-shape gate still rejects arguments that do not apply to bytecode.
	if out, err := e.ctl("module", "run", pkgID, "--session", sessionID, "--args", "unexpected"); err == nil {
		t.Fatalf("bytecode module accepted raw args:\n%s", out)
	}
	// Missing package fails cleanly.
	if out, err := e.ctl("module", "run", "mod_missing", "--session", sessionID); err == nil {
		t.Fatalf("missing package dispatch succeeded:\n%s", out)
	}

	// Task audit trail remains queryable and the task is tied to the session.
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 5*time.Second)
	if !strings.Contains(detail, "linux.bytecode") || !strings.Contains(detail, sessionID) {
		t.Fatalf("dispatched task detail missing capability/session:\n%s", detail)
	}
}
