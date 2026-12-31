package main

import (
	"strings"
	"testing"
)

func TestParamCompletionCandidates(t *testing.T) {
	schema := `{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"target file"},"action":{"type":"string","enum":["kill","suspend","resume"],"default":"kill","description":"process action"},"pid":{"type":"integer","description":"process id"}}}`
	cands := paramCompletionCandidates(schema, "")
	if len(cands) != 3 {
		t.Fatalf("candidates = %v", cands)
	}
	joined := strings.Join(cands, "|")
	for _, want := range []string{"path=\ttarget file (required)", "action=\tprocess action (default=kill, enum=kill|suspend|resume)", "pid=\tprocess id"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing candidate %q in %q", want, joined)
		}
	}
	if got := paramCompletionCandidates(schema, "pa"); len(got) != 1 || !strings.HasPrefix(got[0], "path=\t") {
		t.Fatalf("prefix candidates = %v", got)
	}
	if got := paramCompletionCandidates(schema, "action=s"); len(got) != 1 || !strings.HasPrefix(got[0], "action=suspend\t") {
		t.Fatalf("enum candidates = %v", got)
	}
	if got := paramCompletionCandidates(schema, "unknown="); len(got) != 0 {
		t.Fatalf("unknown key candidates = %v", got)
	}
	if names := schemaParamNames(schema, true); len(names) != 1 || names[0] != "path" {
		t.Fatalf("required names = %v", names)
	}
	if names := schemaParamNames(schema, false); strings.Join(names, ",") != "action,path,pid" {
		t.Fatalf("all names = %v", names)
	}
	if comps := filterCompletions([]string{"sess-1\thost", "sess-2\thost", "task-1\tcap"}, "sess-"); len(comps) != 2 {
		t.Fatalf("filtered = %v", comps)
	}
}
