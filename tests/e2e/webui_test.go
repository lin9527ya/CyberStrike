package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func webPost(t *testing.T, client *http.Client, baseURL, method, token string, body any) (int, map[string]any, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/cyberstrike.v1.ControlService/"+method, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var decoded map[string]any
	_ = json.Unmarshal(data, &decoded)
	return resp.StatusCode, decoded, string(data)
}

func TestM4WebGovernanceConsole(t *testing.T) {
	if testing.Short() {
		t.Skip("M4 web e2e skipped in -short")
	}
	root := repoRoot(t)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	teamserver := buildBinary(t, root, binDir, "./cmd/teamserver", "teamserver")
	adminAddr := "127.0.0.1:" + itoa(freePort(t))
	implantAddr := "127.0.0.1:" + itoa(freePort(t))
	webAddr := "127.0.0.1:" + itoa(freePort(t))
	extraListenerAddr := "127.0.0.1:" + itoa(freePort(t))
	tsLog := filepath.Join(dir, "teamserver.log")
	cmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", filepath.Join(dir, "data"), "--admin-addr", adminAddr,
		"--admin-mtls-addr", "127.0.0.1:0", "--web-addr", webAddr,
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "web-operator-token",
		"--web-build-source", root,
	}, tsLog)
	t.Cleanup(func() { m3Kill(cmd) })
	waitTCP(t, adminAddr, 10*time.Second)
	waitTCP(t, webAddr, 10*time.Second)
	baseURL := "http://" + webAddr
	client := &http.Client{Timeout: 10 * time.Second}

	// Static console and script are served from the embedded web package.
	resp, err := client.Get(baseURL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	htmlText := string(html)
	if resp.StatusCode != 200 || !strings.Contains(htmlText, "CyberStrike 操作工作台") {
		t.Fatalf("web UI not served: status=%d body=%s", resp.StatusCode, html)
	}
	for _, want := range []string{
		`<html lang="zh-CN">`, `aria-label="界面主题"`, `data-theme-choice="light"`,
		`data-theme-choice="dark"`, `localStorage.getItem('cs_theme')`, "操作员登录", "纯人工模式",
		"会话树", "资产矩阵", "C2 控制台", "载荷锻造工厂", "创建监听器", `id="palette"`,
		`data-drawer="files"`, "上传到当前目录",
	} {
		if !strings.Contains(htmlText, want) {
			t.Fatalf("web UI missing %q", want)
		}
	}
	resp, err = client.Get(baseURL + "/ui/style.css")
	if err != nil {
		t.Fatal(err)
	}
	css, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(css), `:root[data-theme="light"]`) ||
		!strings.Contains(string(css), "--bg: #f3f6fb") {
		t.Fatalf("web theme stylesheet not served: status=%d", resp.StatusCode)
	}
	resp, err = client.Get(baseURL + "/ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	jsText := string(js)
	if resp.StatusCode != 200 || !strings.Contains(jsText, "cyberstrike.v1.ControlService") ||
		!strings.Contains(jsText, "localStorage.setItem(THEME_KEY") ||
		!strings.Contains(jsText, "参数 JSON 无效") || !strings.Contains(jsText, "/api/web/build") ||
		!strings.Contains(jsText, "executeConsoleCommand") || !strings.Contains(jsText, "/api/web/tasks/") ||
		!strings.Contains(jsText, "deleteRemoteFileByIndex") {
		t.Fatalf("web app.js not served: status=%d", resp.StatusCode)
	}

	// Unauthenticated Connect-JSON call is rejected with JSON error.
	statusCode, decoded, raw := webPost(t, client, baseURL, "ListSessions", "", map[string]any{})
	if statusCode != http.StatusUnauthorized || decoded["code"] != "unauthenticated" {
		t.Fatalf("unauth ListSessions status=%d body=%s", statusCode, raw)
	}

	// Login over Connect-JSON returns a bearer access token.
	statusCode, decoded, raw = webPost(t, client, baseURL, "Login", "", map[string]any{
		"token": "web-operator-token", "clientName": "web-test",
	})
	if statusCode != 200 {
		t.Fatalf("login status=%d body=%s", statusCode, raw)
	}
	token, _ := decoded["accessToken"].(string)
	if token == "" {
		t.Fatalf("login missing accessToken: %s", raw)
	}

	// Authenticated calls exercise the same ControlService/Protobuf handlers.
	statusCode, _, raw = webPost(t, client, baseURL, "ListSessions", token, map[string]any{})
	if statusCode != 200 {
		t.Fatalf("ListSessions status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "ListPolicyRules", token, map[string]any{})
	if statusCode != 200 || !strings.Contains(raw, "opsec.noise.high_hitl") || decoded["rules"] == nil {
		t.Fatalf("ListPolicyRules status=%d body=%s", statusCode, raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "GetWorldGraph", token, map[string]any{})
	if statusCode != 200 {
		t.Fatalf("GetWorldGraph status=%d body=%s", statusCode, raw)
	}

	// The browser workbench creates the listener and binds a new HTTP carrier
	// port that is not the bootstrap --implant-addr socket.
	statusCode, decoded, raw = webPost(t, client, baseURL, "CreateListener", token, map[string]any{
		"name": "web-listener", "url": "http://" + extraListenerAddr, "vrfId": "vrf-web",
		"allowedCidrs": []string{"127.0.0.0/8"},
	})
	if statusCode != 200 {
		t.Fatalf("CreateListener status=%d body=%s", statusCode, raw)
	}
	listenerObj, _ := decoded["listener"].(map[string]any)
	listenerID, _ := listenerObj["listenerId"].(string)
	if listenerID == "" {
		t.Fatalf("CreateListener missing listenerId: %s", raw)
	}
	waitTCP(t, extraListenerAddr, 5*time.Second)
	probeResp, err := client.Post("http://"+extraListenerAddr+"/v1/handshake", "application/octet-stream", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("dynamic listener port not serving Gateway: %v", err)
	}
	probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusUnauthorized && probeResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("dynamic listener gateway status=%d, want 400/401", probeResp.StatusCode)
	}

	// Web payload build info is authenticated and enabled by --web-build-source.
	buildInfoReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/web/build/info", nil)
	buildInfoReq.Header.Set("Authorization", "Bearer "+token)
	buildInfoResp, err := client.Do(buildInfoReq)
	if err != nil {
		t.Fatal(err)
	}
	defer buildInfoResp.Body.Close()
	var buildInfo map[string]any
	_ = json.NewDecoder(buildInfoResp.Body).Decode(&buildInfo)
	if buildInfoResp.StatusCode != 200 || buildInfo["enabled"] != true {
		t.Fatalf("web build info status=%d body=%v", buildInfoResp.StatusCode, buildInfo)
	}

	// Build and download a real payload entirely through the Web API.
	buildBody, _ := json.Marshal(map[string]any{
		"listener_id": listenerID, "name": "web-e2e", "goos": "linux", "goarch": "amd64",
		"ghost": false, "sleep_sec": 1, "jitter_pct": 10,
	})
	buildReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/web/build", bytes.NewReader(buildBody))
	buildReq.Header.Set("Content-Type", "application/json")
	buildReq.Header.Set("Authorization", "Bearer "+token)
	buildClient := &http.Client{Timeout: 3 * time.Minute}
	buildResp, err := buildClient.Do(buildReq)
	if err != nil {
		t.Fatal(err)
	}
	defer buildResp.Body.Close()
	var built map[string]any
	_ = json.NewDecoder(buildResp.Body).Decode(&built)
	if buildResp.StatusCode != http.StatusCreated {
		t.Fatalf("web payload build status=%d body=%v", buildResp.StatusCode, built)
	}
	buildObj, _ := built["build"].(map[string]any)
	buildID, _ := buildObj["buildId"].(string)
	payloadID, _ := buildObj["payloadId"].(string)
	downloadURL, _ := buildObj["downloadUrl"].(string)
	sizeBytes, _ := buildObj["sizeBytes"].(float64)
	if buildID == "" || payloadID == "" || downloadURL == "" || sizeBytes <= 0 {
		t.Fatalf("web payload build missing fields: %v", built)
	}
	dlReq, _ := http.NewRequest(http.MethodGet, baseURL+downloadURL, nil)
	dlReq.Header.Set("Authorization", "Bearer "+token)
	dlResp, err := buildClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	binary, _ := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if dlResp.StatusCode != 200 || len(binary) != int(sizeBytes) ||
		len(binary) < 4 || !bytes.Equal(binary[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatalf("downloaded payload invalid: status=%d len=%d size=%v", dlResp.StatusCode, len(binary), sizeBytes)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "ListPayloads", token, map[string]any{})
	if statusCode != 200 || !strings.Contains(raw, payloadID) {
		t.Fatalf("ListPayloads missing web-built payload %s: status=%d body=%s", payloadID, statusCode, raw)
	}

	// Envelope lifecycle and approval queue are usable from the browser API.
	statusCode, decoded, raw = webPost(t, client, baseURL, "CreateEnvelope", token, map[string]any{
		"vrfId": "vrf-web", "capabilityIds": []string{"linux.upload"},
		"maxNoiseTier": 3, "riskBudget": 50, "ttlSeconds": 600, "reason": "web issued",
	})
	if statusCode != 200 {
		t.Fatalf("CreateEnvelope status=%d body=%s", statusCode, raw)
	}
	envObj, _ := decoded["envelope"].(map[string]any)
	envID, _ := envObj["envelopeId"].(string)
	if envID == "" {
		t.Fatalf("CreateEnvelope missing envelopeId: %s", raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "ListEnvelopes", token, map[string]any{"vrfId": "vrf-web"})
	if statusCode != 200 || !strings.Contains(raw, envID) {
		t.Fatalf("ListEnvelopes status=%d body=%s", statusCode, raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "RevokeEnvelope", token, map[string]any{
		"envelopeId": envID, "reason": "web test done",
	})
	if statusCode != 200 || !strings.Contains(raw, "REVOKED") {
		t.Fatalf("RevokeEnvelope status=%d body=%s", statusCode, raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "ListApprovals", token, map[string]any{})
	if statusCode != 200 {
		t.Fatalf("ListApprovals status=%d body=%s", statusCode, raw)
	}
	// Unknown Connect method is explicit and non-panicking.
	statusCode, decoded, _ = webPost(t, client, baseURL, "DoesNotExist", token, map[string]any{})
	if statusCode != http.StatusNotImplemented || decoded["code"] != "unimplemented" {
		t.Fatalf("unknown method status=%d decoded=%v", statusCode, decoded)
	}
}
