package capability

import "testing"

func TestLinuxPTYPluginContract(t *testing.T) {
	p := LinuxPTYPlugin
	if p.ID != "linux.pty" || p.NoiseTier != 3 {
		t.Fatalf("unexpected PTY plugin identity/tier: %+v", p)
	}
	if p.AIAllowed {
		t.Fatal("PTY plugin must never allow AI actors")
	}
	if p.LeaseMode.String() != "LEASE_MODE_EXCLUSIVE_MUTATE" {
		t.Fatalf("PTY plugin lease mode = %s, want EXCLUSIVE_MUTATE", p.LeaseMode)
	}
	if !p.RequiresCleanState || len(p.EDRMatrix) == 0 || !p.Behaviors["requires_interactive_boost"] {
		t.Fatalf("PTY plugin missing high-risk metadata: %+v", p)
	}
	if err := LintBuiltin(p, map[string]bool{}); err != nil {
		t.Fatalf("LinuxPTYPlugin failed capability linter: %v", err)
	}
	if _, ok := Lookup("linux.pty"); ok {
		t.Fatal("linux.pty must not be registered as a dispatchable task capability")
	}
}
