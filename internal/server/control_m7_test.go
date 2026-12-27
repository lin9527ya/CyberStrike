package server

import (
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestProbableDiagnosticLayerPriority(t *testing.T) {
	findings := []*pb.DiagnosticFinding{
		{Layer: "task.lifecycle", Status: "OK"},
		{Layer: "transport.implant_offline", Status: "BLOCKED"},
		{Layer: "governance.hitl", Status: "BLOCKED"},
		{Layer: "cleanup.footprints", Status: "WARN"},
	}
	if got := probableDiagnosticLayer(findings); got != "governance.hitl" {
		t.Fatalf("probable layer = %q, want governance.hitl", got)
	}
	if got := probableDiagnosticLayer([]*pb.DiagnosticFinding{{Layer: "task.lifecycle", Status: "OK"}}); got != "none" {
		t.Fatalf("healthy probable layer = %q", got)
	}
	if got := probableDiagnosticLayer(nil); got != "none" {
		t.Fatalf("empty probable layer = %q", got)
	}
}
