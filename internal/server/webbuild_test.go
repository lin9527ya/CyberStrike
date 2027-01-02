package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func TestWebBuildInfoRequiresAuthAndReportsDisabledSource(t *testing.T) {
	app := &App{
		cfg:    Config{WebBuildSource: t.TempDir(), WebBuildTimeout: time.Minute},
		tokens: newTokenStore(),
		logger: slog.Default(),
	}
	srv := httptest.NewServer(newConnectWeb(app).handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/web/build/info")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated build info status=%d, want 401", resp.StatusCode)
	}

	token, _ := app.tokens.Issue("web-test", time.Hour)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/web/build/info", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || body.Enabled {
		t.Fatalf("build info status=%d enabled=%v", resp.StatusCode, body.Enabled)
	}
	if !strings.Contains(body.Reason, "Web 载荷构建未启用") {
		t.Fatalf("disabled build reason=%q", body.Reason)
	}
}

func TestNormalizeWebImplantLang(t *testing.T) {
	for _, ok := range []string{"", "rust", "RUST", " rust "} {
		got, err := normalizeWebImplantLang(ok)
		if err != nil || got != "rust" {
			t.Fatalf("normalizeWebImplantLang(%q) = %q, %v; want rust, nil", ok, got, err)
		}
	}
	if _, err := normalizeWebImplantLang("go"); err == nil || !strings.Contains(err.Error(), "Go 构建路径已删除") {
		t.Fatalf("go language error = %v, want Go build path removed", err)
	}
	if _, err := normalizeWebImplantLang("python"); err == nil || !strings.Contains(err.Error(), "仅支持 rust") {
		t.Fatalf("unknown language error = %v, want only rust", err)
	}
}

func TestValidateCheckinDelaySec(t *testing.T) {
	for _, ok := range []uint32{0, 1, provision.MaxCheckinDelaySec} {
		if err := validateCheckinDelaySec(ok); err != nil {
			t.Fatalf("valid checkin delay %d rejected: %v", ok, err)
		}
	}
	if err := validateCheckinDelaySec(provision.MaxCheckinDelaySec + 1); err == nil || !strings.Contains(err.Error(), "首次回连延迟") {
		t.Fatalf("checkin delay above max error = %v", err)
	}
}

func TestValidateDripDelayMs(t *testing.T) {
	for _, ok := range []uint32{0, 1, provision.MaxDripDelayMs} {
		if err := validateDripDelayMs(ok); err != nil {
			t.Fatalf("valid drip delay %d rejected: %v", ok, err)
		}
	}
	if err := validateDripDelayMs(provision.MaxDripDelayMs + 1); err == nil || !strings.Contains(err.Error(), "分滴加载延迟") {
		t.Fatalf("drip delay above max error = %v", err)
	}
}

func TestNormalizeWebEnvGuard(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", "off"}, {"off", "off"}, {" DEBUGGER ", "debugger"}, {"sandbox", "sandbox"}, {"Strict", "strict"},
	} {
		got, err := normalizeWebEnvGuard(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("normalizeWebEnvGuard(%q) = %q err=%v, want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"paranoid", "1", "all"} {
		if _, err := normalizeWebEnvGuard(bad); err == nil || !strings.Contains(err.Error(), "环境守卫") {
			t.Fatalf("invalid env_guard %q error=%v", bad, err)
		}
	}
}

func TestSafeDownloadFilename(t *testing.T) {
	if got := safeDownloadFilename("bad/name", "windows"); got != "bad_name.exe" {
		t.Fatalf("windows filename=%q", got)
	}
	if got := safeDownloadFilename("", "linux"); got != "payload" {
		t.Fatalf("empty filename=%q", got)
	}
	if got := safeDownloadFilename("demo.exe", "windows"); got != "demo.exe" {
		t.Fatalf("existing exe filename=%q", got)
	}
}

func seedWebBuildRecord(t *testing.T, env *webTestEnv) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().UnixMilli()
	err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO payloads (payload_id, implant_uuid, listener_id, name, sha256, build_spec_json, kill_date_at, created_at)
VALUES ('payload-1', 'implant-1', 'listener-1', 'build-original', 'sha-1', '{}', 0, ?)`, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO web_payload_builds
  (build_id, payload_id, implant_uuid, listener_id, name, goos, goarch, ghost, artifact_id, sha256, size_bytes, created_at)
VALUES ('build-1', 'payload-1', 'implant-1', 'listener-1', 'build-original', 'linux', 'amd64', 0, 'sha-1', 'sha-1', 1024, ?)`, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func doWebBuildReq(t *testing.T, env *webTestEnv, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	return rec
}

func TestWebBuildRecordRenameAndDelete(t *testing.T) {
	env := newWebTestEnv(t)
	seedWebBuildRecord(t, env)
	token, _ := env.app.tokens.Issue("web-op", time.Hour)
	ctx := context.Background()

	if rec := doWebBuildReq(t, env, http.MethodPatch, "/api/web/builds/build-1", `{"name":"x"}`, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated rename status=%d, want 401", rec.Code)
	}
	if rec := doWebBuildReq(t, env, http.MethodDelete, "/api/web/builds/build-1", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated delete status=%d, want 401", rec.Code)
	}
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"name":""}`, http.StatusBadRequest},
		{`{"name":"   "}`, http.StatusBadRequest},
		{`{"name":"` + strings.Repeat("a", 121) + `"}`, http.StatusBadRequest},
		{`not-json`, http.StatusBadRequest},
	} {
		rec := doWebBuildReq(t, env, http.MethodPatch, "/api/web/builds/build-1", tc.body, token)
		if rec.Code != tc.code {
			t.Fatalf("rename body=%q status=%d, want %d (%s)", tc.body, rec.Code, tc.code, rec.Body.String())
		}
	}
	rec := doWebBuildReq(t, env, http.MethodPatch, "/api/web/builds/build-1", `{"name":"renamed-payload"}`, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("rename status=%d body=%s", rec.Code, rec.Body.String())
	}
	var renamed struct {
		Build webPayloadBuild `json:"build"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &renamed); err != nil {
		t.Fatal(err)
	}
	if renamed.Build.Name != "renamed-payload" || renamed.Build.DownloadURL != "/api/web/builds/build-1/download" {
		t.Fatalf("renamed build = %+v", renamed.Build)
	}
	var buildName, payloadName string
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT name FROM web_payload_builds WHERE build_id = 'build-1'`).Scan(&buildName); err != nil {
		t.Fatal(err)
	}
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT name FROM payloads WHERE payload_id = 'payload-1'`).Scan(&payloadName); err != nil {
		t.Fatal(err)
	}
	if buildName != "renamed-payload" || payloadName != "renamed-payload" {
		t.Fatalf("stored names build=%q payload=%q", buildName, payloadName)
	}
	rec = doWebBuildReq(t, env, http.MethodGet, "/api/web/builds/build-1", "", token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "renamed-payload") {
		t.Fatalf("get build status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doWebBuildReq(t, env, http.MethodPatch, "/api/web/builds/missing", `{"name":"x"}`, token); rec.Code != http.StatusNotFound {
		t.Fatalf("rename missing status=%d, want 404", rec.Code)
	}

	rec = doWebBuildReq(t, env, http.MethodDelete, "/api/web/builds/build-1", "", token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	var builds int
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM web_payload_builds`).Scan(&builds); err != nil {
		t.Fatal(err)
	}
	if builds != 0 {
		t.Fatalf("web_payload_builds rows after delete = %d", builds)
	}
	var payloads int
	if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM payloads WHERE payload_id = 'payload-1'`).Scan(&payloads); err != nil {
		t.Fatal(err)
	}
	if payloads != 1 {
		t.Fatalf("payload lineage rows after build delete = %d, want 1", payloads)
	}
	if rec := doWebBuildReq(t, env, http.MethodDelete, "/api/web/builds/build-1", "", token); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete status=%d, want 404", rec.Code)
	}
	if rec := doWebBuildReq(t, env, http.MethodGet, "/api/web/builds/build-1/download", "", token); rec.Code != http.StatusNotFound {
		t.Fatalf("download deleted build status=%d, want 404", rec.Code)
	}
	rec = doWebBuildReq(t, env, http.MethodGet, "/api/web/builds", "", token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"builds":[]`) {
		t.Fatalf("list builds after delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, action := range []string{"payload.build.rename", "payload.build.delete"} {
		var n int
		if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("audit action %s missing", action)
		}
	}
}
