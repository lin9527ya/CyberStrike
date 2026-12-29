package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func TestWebPlaybookListAndExecute(t *testing.T) {
	env := newWebTestEnv(t)
	ctx := context.Background()
	world := worldmodel.New(env.app.store)
	env.app.world = world
	env.app.tasks = task.New(env.app.store, world, nil)
	env.web.control = NewControlServer(env.app)

	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('listener-1', 'lab', 'HTTP', 'http://127.0.0.1:8080', 'vrf-1', '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`, now, now); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	sid, err := world.RegisterCheckin(ctx, worldmodel.CheckinInput{
		TraceID: "tr-pb", ListenerID: "listener-1", VRFID: "vrf-1", ImplantUUID: "imp-pb",
		Report: &pb.CheckinReport{
			ImplantUuid: "imp-pb", Hostname: "lab-pb", OsFamily: "linux", OsBuild: "6.12",
			Arch: "amd64", Username: "op", Uid: 1000, MachineId: "m-pb",
			SleepSec: 1, JitterPct: 10, IpAddresses: []string{"127.0.0.1"},
		},
		Now: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("checkin: %v", err)
	}
	token, _ := env.app.tokens.Issue("pb-op", time.Hour)

	// Unauthenticated GET -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/web/playbook", nil)
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET status=%d, want 401", rec.Code)
	}

	// Authenticated GET lists builtin playbooks.
	req = httptest.NewRequest(http.MethodGet, "/api/web/playbook", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET playbooks status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Playbooks []struct {
			ID    string `json:"id"`
			Nodes []struct {
				ID string `json:"id"`
			} `json:"nodes"`
		} `json:"playbooks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Playbooks) < 3 {
		t.Fatalf("playbooks = %d, want >= 3", len(listResp.Playbooks))
	}

	// POST recon-5 submits 5 tasks in topological order.
	body := `{"playbookId":"recon-5","sessionId":"` + sid + `"}`
	req = httptest.NewRequest(http.MethodPost, "/api/web/playbook", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST recon-5 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var runResp struct {
		PlaybookID string               `json:"playbookId"`
		Run        pbRunResultAliasJSON `json:"run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &runResp); err != nil {
		t.Fatal(err)
	}
	if runResp.PlaybookID != "recon-5" || runResp.Run.Submitted != 5 || runResp.Run.Failed != 0 {
		t.Fatalf("run response = %s", rec.Body.String())
	}
	if strings.TrimSpace(runResp.Run.TraceID) == "" {
		t.Fatalf("playbook run traceId is empty: %s", rec.Body.String())
	}
	var missingTrace int
	if err := env.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM tasks WHERE trace_id = ? AND session_id = ?`, runResp.Run.TraceID, sid).Scan(&missingTrace); err != nil {
		t.Fatal(err)
	}
	if missingTrace != 5 {
		t.Fatalf("tasks with playbook trace %q = %d, want 5", runResp.Run.TraceID, missingTrace)
	}

	// POST port-probe without target -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/web/playbook", strings.NewReader(`{"playbookId":"port-probe","sessionId":"`+sid+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("port-probe missing target status=%d body=%s", rec.Code, rec.Body.String())
	}

	// POST port-probe with target succeeds
	req = httptest.NewRequest(http.MethodPost, "/api/web/playbook",
		strings.NewReader(`{"playbookId":"port-probe","sessionId":"`+sid+`","params":{"port_check":{"target":"127.0.0.1:8080","timeout_ms":200}}}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("port-probe status=%d body=%s", rec.Code, rec.Body.String())
	}
}

type pbRunResultAliasJSON struct {
	Submitted int      `json:"submitted"`
	Failed    int      `json:"failed"`
	Skipped   int      `json:"skipped"`
	TraceID   string   `json:"traceId"`
	Order     []string `json:"order"`
}
