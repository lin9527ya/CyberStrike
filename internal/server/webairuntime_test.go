package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func TestWebAIRuntimeSnapshotReadOnlyAndMutedWithoutAI(t *testing.T) {
	env, ctrl, sid, token, authCtx := newM10PlaybookEnv(t)

	// Unauthenticated request is rejected.
	req := httptest.NewRequest(http.MethodGet, "/api/web/ai-runtime", nil)
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d, want 401", rec.Code)
	}

	get := func() map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/web/ai-runtime", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET ai-runtime status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// No AI activity: drawer stays muted, but catalog metadata is still present.
	before := get()
	if before["available"] != false {
		t.Fatalf("available=%v before AI activity, want false", before["available"])
	}
	summary := before["summary"].(map[string]any)
	if summary["aiTasks"].(float64) != 0 || summary["aiPlaybookRuns"].(float64) != 0 {
		t.Fatalf("summary before AI = %v", summary)
	}
	mcpInfo := before["mcp"].(map[string]any)
	if len(mcpInfo["staticTools"].([]any)) < 5 || len(mcpInfo["capabilityTools"].([]any)) == 0 {
		t.Fatalf("mcp catalog missing: %v", mcpInfo)
	}
	red := before["redaction"].(map[string]any)
	if notes, _ := red["notes"].([]any); len(notes) < 3 {
		t.Fatalf("redaction contract notes = %v", red)
	}

	// Generate AI_AGENT activity through the MCP role context: run recon-5.
	mcpCtx := context.WithValue(authCtx, controlPrincipalKey{}, controlPrincipal{Role: pki.RoleMCP, CommonName: "mcp-agent"})
	runResp, err := ctrl.RunPlaybook(mcpCtx, &pb.RunPlaybookRequest{PlaybookId: "recon-5", SessionId: sid})
	if err != nil {
		t.Fatalf("MCP RunPlaybook: %v", err)
	}

	after := get()
	if after["available"] != true {
		t.Fatalf("available=%v after AI activity, want true", after["available"])
	}
	summary = after["summary"].(map[string]any)
	if summary["aiTasks"].(float64) != 5 || summary["aiPlaybookRuns"].(float64) != 1 || summary["aiAudits"].(float64) < 6 {
		t.Fatalf("summary after AI = %v", summary)
	}
	traces := after["trajectories"].([]any)
	if len(traces) != 1 {
		t.Fatalf("trajectories = %v, want 1", traces)
	}
	trace := traces[0].(map[string]any)
	if trace["traceId"] != runResp.GetRun().GetTraceId() || trace["actorId"] != "mcp-agent" || trace["taskCount"].(float64) != 5 {
		t.Fatalf("trajectory = %v", trace)
	}
	if runs, _ := after["playbookRuns"].([]any); len(runs) != 1 {
		t.Fatalf("playbookRuns = %v, want 1", after["playbookRuns"])
	}
	if audits, _ := after["audits"].([]any); len(audits) < 6 {
		t.Fatalf("audits = %v, want >= 6", after["audits"])
	}
}
