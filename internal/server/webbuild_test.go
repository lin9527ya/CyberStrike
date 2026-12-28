package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebBuildInfoRequiresAuthAndReportsDisabledSource(t *testing.T) {
	app := &App{
		cfg:    Config{WebBuildSource: t.TempDir(), WebBuildGoBinary: "go", WebBuildTimeout: time.Minute},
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
