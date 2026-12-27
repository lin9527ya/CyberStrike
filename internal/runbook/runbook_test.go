package runbook

import "testing"

func TestFiveRunbooksAndDefaults(t *testing.T) {
	all := All()
	if len(all) != 5 {
		t.Fatalf("runbooks = %d, want 5", len(all))
	}
	seen := map[string]bool{}
	for _, s := range all {
		if seen[s.ID] || len(s.Steps) == 0 || len(s.Commands) == 0 {
			t.Fatalf("invalid scenario %+v", s)
		}
		seen[s.ID] = true
	}
	ts, ok := Get("teamserver")
	if !ok || ts.DefaultMode != "freeze" || !ts.Reversible || !ts.RequiresHardware {
		t.Fatalf("teamserver runbook must default to reversible freeze and require hardware for shred: %+v", ts)
	}
	ai, _ := Get("AI")
	if ai.ID != "ai" {
		t.Fatalf("case-insensitive lookup failed: %+v", ai)
	}
	if _, ok := Get("missing"); ok {
		t.Fatal("unknown runbook accepted")
	}
}
