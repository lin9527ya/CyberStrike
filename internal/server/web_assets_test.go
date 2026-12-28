package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmbeddedWebConsoleChineseAndThemeAssets(t *testing.T) {
	web := newConnectWeb(&App{tokens: newTokenStore(), logger: slog.Default()})
	srv := httptest.NewServer(web.handler())
	defer srv.Close()
	get := func(path string) string {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, resp.StatusCode, body)
		}
		return string(body)
	}

	html := get("/ui/")
	if strings.Contains(html, "Governance Console") || strings.Contains(html, "CyberStrike 治理控制台") {
		t.Fatal("web UI still contains an English console title")
	}
	for _, want := range []string{
		`<html lang="zh-CN">`, "CyberStrike 操作工作台", `aria-label="界面主题"`,
		`data-theme-choice="light"`, `data-theme-choice="dark"`,
		`localStorage.getItem('cs_theme')`, "操作员登录", "纯人工模式", "会话树",
		"资产矩阵", "世界模型", "C2 控制台", "载荷锻造工厂", "创建监听器",
		"生成载荷并下载", "治理与审批", "审计与清理", `id="palette"`, `id="console-input"`,
		`data-drawer="files"`, `id="file-path"`, `id="file-upload"`, "上传到当前目录",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing %q", want)
		}
	}

	css := get("/ui/style.css")
	for _, want := range []string{
		`:root[data-theme="light"]`, "--bg: #f3f6fb", "--header-bg",
		`.theme-switch button[aria-pressed="true"]`, "@media (prefers-reduced-motion: reduce)",
		"var(--badge-bad-border)", "var(--graph-text)", ".operations-grid", ".bottom-dock", ".palette",
		".file-toolbar",
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("style.css missing %q", want)
		}
	}

	js := get("/ui/app.js")
	for _, want := range []string{
		"const THEME_KEY = 'cs_theme'", "function applyTheme",
		"localStorage.setItem(THEME_KEY", "参数 JSON 无效", "会话失联（结果未知）",
		"暂无数据", "已连接", "handleBuildSubmit", "/api/web/build", "handleConsoleSubmit",
		"executeConsoleCommand", "claimSelectedSession", "refreshView", "/api/web/tasks/",
		"browseFiles", "downloadRemoteFileByIndex", "deleteRemoteFileByIndex", "uploadFileToCurrentDir", "printTaskResult",
	} {
		if !strings.Contains(js, want) {
			t.Fatalf("app.js missing %q", want)
		}
	}
}
