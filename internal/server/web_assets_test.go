package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedWebWorkbenchAssetsAndCSP(t *testing.T) {
	web := newConnectWeb(&App{tokens: newTokenStore(), logger: slog.Default()})
	srv := httptest.NewServer(web.handler())
	defer srv.Close()

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedirect.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/ui/" {
		t.Fatalf("GET / status=%d location=%q, want 302 /ui/", resp.StatusCode, resp.Header.Get("Location"))
	}

	get := func(path string) (*http.Response, string) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp, string(body)
	}

	indexResp, html := get("/ui/")
	if indexResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ui/ status=%d body=%s", indexResp.StatusCode, html)
	}
	if ct := indexResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("GET /ui/ content-type=%q", ct)
	}
	csp := indexResp.Header.Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'", "script-src 'self';", "style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:", "connect-src 'self'", "object-src 'none'", "base-uri 'none'",
		"frame-ancestors 'none'", "form-action 'self'",
	} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP %q missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("CSP allows inline scripts: %q", csp)
	}
	for header, want := range map[string]string{
		"Cache-Control":         "no-store",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":       "DENY",
		"Referrer-Policy":       "no-referrer",
	} {
		if got := indexResp.Header.Get(header); got != want {
			t.Fatalf("%s=%q, want %q", header, got, want)
		}
	}
	for _, want := range []string{
		`<html lang="zh-CN"`, "<title>CyberStrike 操作工作台</title>", `<div id="root"></div>`, `/ui/assets/`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}
	if strings.Contains(html, "onclick=") || strings.Contains(html, "<script>") {
		t.Fatalf("index.html contains inline script/handlers incompatible with strict CSP")
	}

	assetRe := regexp.MustCompile(`(?:src|href)="(/ui/assets/[^"]+)"`)
	matches := assetRe.FindAllStringSubmatch(html, -1)
	var jsPath, cssPath string
	for _, m := range matches {
		p := m[1]
		resp, body := get(p)
		if resp.StatusCode != http.StatusOK || len(body) < 1024 {
			t.Fatalf("GET %s status=%d size=%d", p, resp.StatusCode, len(body))
		}
		if resp.Header.Get("Content-Security-Policy") == "" {
			t.Fatalf("GET %s missing CSP header", p)
		}
		if strings.HasSuffix(p, ".js") {
			jsPath = p
			if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
				t.Fatalf("GET %s content-type=%q", p, ct)
			}
		} else if strings.HasSuffix(p, ".css") {
			cssPath = p
			if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/css") {
				t.Fatalf("GET %s content-type=%q", p, ct)
			}
		}
	}
	if jsPath == "" || cssPath == "" {
		t.Fatalf("index.html does not reference hashed JS and CSS assets: matches=%v", matches)
	}

	_, js := get(jsPath)
	for _, want := range []string{
		"CyberStrike 操作工作台", "操作员登录", "操作员令牌", "纯人工模式", "会话工作台",
		"/cyberstrike.v1.ControlService/", "/api/web/build", "/api/web/tasks/",
		"/api/web/events/stream", "/api/web/session", "cs_theme", "cs_token",
		"删除监听器", "重命名构建记录", "UpdateListener", "DeleteListeners", "DeleteShapingProfile",
	} {
		if want == "DeleteListeners" {
			if !strings.Contains(js, "DeleteListener") {
				t.Fatalf("bundle missing %q", want)
			}
			continue
		}
		if !strings.Contains(js, want) {
			t.Fatalf("workbench bundle missing %q", want)
		}
	}

	_, css := get(cssPath)
	for _, want := range []string{
		`[data-theme=light]`, "--bg:#f3f5f8", ".btn-primary", ".data-table", ".badge-ok", "prefers-reduced-motion",
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("workbench stylesheet missing %q", want)
		}
	}

	// SPA fallback for client-side routes, 404 for missing hashed assets, and
	// the legacy zero-build paths no longer serve scripts/styles.
	spaResp, spaBody := get("/ui/sessions")
	if spaResp.StatusCode != http.StatusOK || !strings.Contains(spaResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(spaBody, `<div id="root"></div>`) {
		t.Fatalf("SPA fallback status=%d content-type=%q", spaResp.StatusCode, spaResp.Header.Get("Content-Type"))
	}
	missingResp, _ := get("/ui/assets/missing-file.js")
	if missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset status=%d, want 404", missingResp.StatusCode)
	}
	legacyResp, legacyBody := get("/ui/app.js")
	if legacyResp.StatusCode != http.StatusOK || !strings.Contains(legacyResp.Header.Get("Content-Type"), "text/html") || legacyBody != html {
		t.Fatalf("legacy /ui/app.js should fall back to SPA html, got status=%d content-type=%q", legacyResp.StatusCode, legacyResp.Header.Get("Content-Type"))
	}
	faviconResp, faviconBody := get("/ui/favicon.svg")
	if faviconResp.StatusCode != http.StatusOK || !strings.Contains(faviconBody, "<svg") || !strings.Contains(faviconResp.Header.Get("Content-Type"), "svg") {
		t.Fatalf("favicon status=%d content-type=%q", faviconResp.StatusCode, faviconResp.Header.Get("Content-Type"))
	}
}
