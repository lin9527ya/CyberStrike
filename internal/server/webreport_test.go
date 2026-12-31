package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func TestWebReportEndpoints(t *testing.T) {
	env := newWebTestEnv(t)
	env.app.world = worldmodel.New(env.app.store)
	env.app.tasks = task.New(env.app.store, env.app.world, nil)
	token, _ := env.app.tokens.Issue("report-test", time.Hour)
	handler := env.web.handler()

	do := func(method, target, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodGet, "/api/web/report?format=html", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("html report status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "cyberstrike-report-") ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("html report headers = %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("html report CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	body := rec.Body.String()
	for _, want := range []string{"CyberStrike Engagement Report", "ATT&amp;CK Coverage", "Audit Timeline"} {
		if !strings.Contains(body, want) {
			t.Errorf("html report missing %q", want)
		}
	}

	rec = do(http.MethodGet, "/api/web/report?format=json", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("json report status=%d", rec.Code)
	}
	var snap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil || snap["summary"] == nil {
		t.Fatalf("json report invalid: %v body=%s", err, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/web/report?format=navigator", token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "enterprise-attack") {
		t.Fatalf("navigator report status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/web/report?format=md", token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "# CyberStrike Engagement Report") {
		t.Fatalf("md report status=%d", rec.Code)
	}
	if rec = do(http.MethodGet, "/api/web/report?format=docx", token); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad format status=%d", rec.Code)
	}
	if rec = do(http.MethodPost, "/api/web/report?format=html", token); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST report status=%d", rec.Code)
	}
	if rec = do(http.MethodGet, "/api/web/report?format=html", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated report status=%d", rec.Code)
	}
}
