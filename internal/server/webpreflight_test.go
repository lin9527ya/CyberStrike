package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func fakeCargoBinary(t *testing.T) string {
	t.Helper()
	name := "cargo"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CYBERSTRIKE_CARGO", p)
	return p
}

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
	// Invalid JSON -> 400 (simulate enabled environment pointing at a temp dir with implant/workhorse-rs/Cargo.toml)
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "implant", "workhorse-rs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "implant", "workhorse-rs", "Cargo.toml"), []byte("[package]\nname = \"workhorse\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeCargoBinary(t)
	env.app.cfg.WebBuildSource = srcDir
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`not-json`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// Explicit implant_lang=go is rejected now that the Go build path is removed.
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{"goos":"linux","implant_lang":"go"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Go 构建路径已删除") {
		t.Fatalf("go language preflight status=%d body=%s, want 400 Go-removed error", rec.Code, rec.Body.String())
	}
	// checkin_delay_sec is bounded before any cargo invocation.
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{"goos":"linux","checkin_delay_sec":3601}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "首次回连延迟") {
		t.Fatalf("bad checkin delay preflight status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// drip_delay_ms is bounded before any cargo invocation.
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{"goos":"linux","drip_delay_ms":1001}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "分滴加载延迟") {
		t.Fatalf("bad drip delay preflight status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// env_guard is validated before any cargo invocation.
	req = httptest.NewRequest(http.MethodPost, "/api/web/preflight", strings.NewReader(`{"goos":"linux","env_guard":"paranoid"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "环境守卫") {
		t.Fatalf("bad env guard preflight status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
}
