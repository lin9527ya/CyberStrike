package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebPreflightRequiresAuthAndValidatesInput(t *testing.T) {
	env := newWebTestEnv(t)
	// Unauthenticated POST -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated preflight status=%d, want 401", rec.Code)
	}
	// GET -> 405
	token, _ := env.app.tokens.Issue("pf-op", time.Hour)
	req = httptest.NewRequest(http.MethodGet, "/api/web/preflight", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET preflight status=%d, want 405", rec.Code)
	}
	// Disabled build source -> 503
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{"goos":"linux"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled preflight status=%d body=%s, want 503", rec.Code, rec.Body.String())
	}
	// Invalid JSON -> 400 (simulate enabled environment pointing at a temp dir with go.mod + implant/workhorse)
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "implant", "workhorse"), 0o700); err != nil {
		t.Fatal(err)
	}
	env.app.cfg.WebBuildSource = srcDir
	env.app.cfg.WebBuildGoBinary = "go"
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`not-json`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
}
