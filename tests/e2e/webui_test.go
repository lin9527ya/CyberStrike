package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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

func webRequest(t *testing.T, client *http.Client, method, url, token string, body string) (int, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

// waitWebPortClosed waits until a released dynamic listener port stops
// accepting connections.
func waitWebPortClosed(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("port %s is still accepting connections", addr)
}

func assertGatewayServes(t *testing.T, client *http.Client, addr string) {
	t.Helper()
	waitTCP(t, addr, 5*time.Second)
	probeResp, err := client.Post("http://"+addr+"/v1/handshake", "application/octet-stream", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("dynamic listener port %s not serving Gateway: %v", addr, err)
	}
	probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusUnauthorized && probeResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("dynamic listener gateway status=%d, want 400/401", probeResp.StatusCode)
	}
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
	updatedListenerAddr := "127.0.0.1:" + itoa(freePort(t))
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

	// Static workbench: embedded Vite build with strict CSP and no inline
	// scripts/handlers.
	resp, err := client.Get(baseURL + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	htmlBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	htmlText := string(htmlBytes)
	if resp.StatusCode != 200 || !strings.Contains(htmlText, "CyberStrike 操作工作台") || !strings.Contains(htmlText, `<div id="root"></div>`) {
		t.Fatalf("web UI not served: status=%d body=%s", resp.StatusCode, htmlText)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") || !strings.Contains(csp, "object-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("web UI CSP header missing or too permissive: %q", csp)
	}
	if strings.Contains(htmlText, "onclick=") || strings.Contains(htmlText, "<script>") {
		t.Fatalf("web UI contains inline scripts/handlers incompatible with strict CSP: %s", htmlText)
	}
	assetRe := regexp.MustCompile(`(?:src|href)="(/ui/assets/[^"]+)"`)
	matches := assetRe.FindAllStringSubmatch(htmlText, -1)
	var jsText, cssText string
	for _, m := range matches {
		code, body := webRequest(t, client, http.MethodGet, baseURL+m[1], "", "")
		if code != 200 || len(body) < 1024 {
			t.Fatalf("GET %s status=%d len=%d", m[1], code, len(body))
		}
		if strings.HasSuffix(m[1], ".js") {
			jsText = body
		} else if strings.HasSuffix(m[1], ".css") {
			cssText = body
		}
	}
	if jsText == "" || cssText == "" {
		t.Fatalf("index.html does not reference hashed JS/CSS assets: %v", matches)
	}
	for _, want := range []string{
		"CyberStrike 操作工作台", "操作员登录", "操作员令牌", "纯人工模式", "会话工作台",
		"cyberstrike.v1.ControlService", "/api/web/build", "/api/web/tasks/", "/api/web/events/stream",
		"/api/web/session", "cs_theme", "cs_token", "删除监听器", "重命名构建记录",
		"UpdateListener", "DeleteListener", "UpdateEdgeNode", "DeleteShapingProfile",
		"StartShapingRollout", "CommitShapingRollout", "RollbackShapingRollout", "金丝雀发布",
	} {
		if !strings.Contains(jsText, want) {
			t.Fatalf("web workbench bundle missing %q", want)
		}
	}
	for _, want := range []string{`[data-theme=light]`, "--bg:#f3f5f8", ".data-table", ".btn-primary"} {
		if !strings.Contains(cssText, want) {
			t.Fatalf("web workbench stylesheet missing %q", want)
		}
	}
	// Legacy zero-build script paths are no longer served as JS.
	legacyStatus, legacyBody := webRequest(t, client, http.MethodGet, baseURL+"/ui/app.js", "", "")
	if legacyStatus != 200 || strings.Contains(legacyBody, "cyberstrike.v1.ControlService") || !strings.Contains(legacyBody, `<div id="root"></div>`) {
		t.Fatalf("legacy /ui/app.js should fall back to SPA index.html, got status=%d", legacyStatus)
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
	assertGatewayServes(t, client, extraListenerAddr)

	// UpdateListener edits name, URL and RoE scope: the new URL is bound and
	// the old dynamic port is released.
	statusCode, decoded, raw = webPost(t, client, baseURL, "UpdateListener", token, map[string]any{
		"listenerId": listenerID, "name": "web-listener-renamed", "url": "http://" + updatedListenerAddr,
		"allowedCidrs": []string{"127.0.0.0/8", "10.9.0.0/16"},
	})
	if statusCode != 200 {
		t.Fatalf("UpdateListener status=%d body=%s", statusCode, raw)
	}
	updatedListener, _ := decoded["listener"].(map[string]any)
	if updatedListener["name"] != "web-listener-renamed" || updatedListener["url"] != "http://"+updatedListenerAddr || updatedListener["vrfId"] != "vrf-web" {
		t.Fatalf("UpdateListener returned unexpected listener: %s", raw)
	}
	if cidrs, _ := updatedListener["allowedCidrs"].([]any); len(cidrs) != 2 {
		t.Fatalf("UpdateListener allowedCidrs=%v, want 2 entries", updatedListener["allowedCidrs"])
	}
	assertGatewayServes(t, client, updatedListenerAddr)
	waitWebPortClosed(t, extraListenerAddr, 5*time.Second)

	// Listener update also rejects invalid input and keeps state unchanged.
	statusCode, decoded, _ = webPost(t, client, baseURL, "UpdateListener", token, map[string]any{
		"listenerId": listenerID, "name": "bad", "url": "http://" + updatedListenerAddr, "allowedCidrs": []string{},
	})
	if statusCode != http.StatusBadRequest || decoded["code"] != "invalid_argument" {
		t.Fatalf("UpdateListener empty scope status=%d body=%v", statusCode, decoded)
	}

	// Shaping profile active flag round-trips and profile deletion works.
	profileSpec := `{"hosts":["cdn.example.test"],"paths":["/api/v1/telemetry"]}`
	statusCode, decoded, raw = webPost(t, client, baseURL, "PublishShapingProfile", token, map[string]any{
		"listenerId": listenerID, "profileId": "p1", "version": 1, "specJson": profileSpec, "active": true,
	})
	if statusCode != 200 {
		t.Fatalf("PublishShapingProfile status=%d body=%s", statusCode, raw)
	}
	profileObj, _ := decoded["profile"].(map[string]any)
	if profileObj["active"] != true {
		t.Fatalf("PublishShapingProfile response missing active=true: %s", raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "ListShapingProfiles", token, map[string]any{"listenerId": listenerID})
	profiles, _ := decoded["profiles"].([]any)
	if statusCode != 200 || len(profiles) != 1 || profiles[0].(map[string]any)["active"] != true {
		t.Fatalf("ListShapingProfiles status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "PublishShapingProfile", token, map[string]any{
		"listenerId": listenerID, "profileId": "p1", "version": 1,
		"specJson": profiles[0].(map[string]any)["specJson"], "active": false,
	})
	if statusCode != 200 {
		t.Fatalf("disable shaping profile status=%d body=%s", statusCode, raw)
	}
	// proto3 JSON omits default-valued false booleans.
	if active, ok := decoded["profile"].(map[string]any)["active"]; ok && active != false {
		t.Fatalf("disable shaping profile status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "ListShapingProfiles", token, map[string]any{"listenerId": listenerID})
	profiles, _ = decoded["profiles"].([]any)
	if statusCode != 200 || len(profiles) != 1 {
		t.Fatalf("ListShapingProfiles after disable status=%d body=%s", statusCode, raw)
	}
	if active, ok := profiles[0].(map[string]any)["active"]; ok && active != false {
		t.Fatalf("ListShapingProfiles after disable status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "DeleteShapingProfile", token, map[string]any{
		"listenerId": listenerID, "profileId": "p1", "version": 1,
	})
	if statusCode != 200 || decoded["deleted"] != true {
		t.Fatalf("DeleteShapingProfile status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "ListShapingProfiles", token, map[string]any{"listenerId": listenerID})
	if profiles, _ := decoded["profiles"].([]any); statusCode != 200 || len(profiles) != 0 {
		t.Fatalf("ListShapingProfiles after delete status=%d body=%s", statusCode, raw)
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
		"listener_id": listenerID, "name": "web-e2e", "goos": "linux", "goarch": "amd64", "implant_lang": "go",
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
	implantUUID, _ := buildObj["implantUuid"].(string)
	downloadURL, _ := buildObj["downloadUrl"].(string)
	sizeBytes, _ := buildObj["sizeBytes"].(float64)
	if buildID == "" || payloadID == "" || implantUUID == "" || downloadURL == "" || sizeBytes <= 0 {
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

	// Build records can be renamed and deleted; deleting the record keeps the
	// payload lineage and the content-addressed artifact for audit.
	statusCode, raw = webRequest(t, client, http.MethodPatch, baseURL+"/api/web/builds/"+buildID, token, `{"name":"web-e2e-renamed"}`)
	if statusCode != 200 || !strings.Contains(raw, "web-e2e-renamed") {
		t.Fatalf("rename build status=%d body=%s", statusCode, raw)
	}
	statusCode, raw = webRequest(t, client, http.MethodPatch, baseURL+"/api/web/builds/"+buildID, token, `{"name":"  "}`)
	if statusCode != http.StatusBadRequest {
		t.Fatalf("rename build with empty name status=%d body=%s", statusCode, raw)
	}
	statusCode, raw = webRequest(t, client, http.MethodGet, baseURL+"/api/web/builds", token, "")
	if statusCode != 200 || !strings.Contains(raw, "web-e2e-renamed") {
		t.Fatalf("list builds after rename status=%d body=%s", statusCode, raw)
	}
	statusCode, raw = webRequest(t, client, http.MethodDelete, baseURL+"/api/web/builds/"+buildID, token, "")
	if statusCode != 200 || !strings.Contains(raw, `"deleted":true`) {
		t.Fatalf("delete build record status=%d body=%s", statusCode, raw)
	}
	statusCode, raw = webRequest(t, client, http.MethodGet, baseURL+"/api/web/builds", token, "")
	if statusCode != 200 || strings.Contains(raw, buildID) {
		t.Fatalf("list builds after delete status=%d body=%s", statusCode, raw)
	}
	statusCode, raw = webRequest(t, client, http.MethodGet, baseURL+downloadURL, token, "")
	if statusCode != http.StatusNotFound {
		t.Fatalf("download deleted build record status=%d body=%s", statusCode, raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "ListPayloads", token, map[string]any{})
	if statusCode != 200 || !strings.Contains(raw, payloadID) {
		t.Fatalf("payload lineage lost after build record delete: status=%d body=%s", statusCode, raw)
	}

	// DeleteListener refuses while an active implant is attached, then
	// succeeds after the implant is revoked and releases the dynamic port.
	statusCode, decoded, raw = webPost(t, client, baseURL, "DeleteListener", token, map[string]any{"listenerId": listenerID})
	if statusCode != http.StatusPreconditionFailed || decoded["code"] != "failed_precondition" || !strings.Contains(raw, "active implant") {
		t.Fatalf("DeleteListener with active implant status=%d body=%s", statusCode, raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "RevokeImplant", token, map[string]any{"implantUuid": implantUUID})
	if statusCode != 200 {
		t.Fatalf("RevokeImplant status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "DeleteListener", token, map[string]any{"listenerId": listenerID})
	if statusCode != 200 || decoded["deleted"] != true {
		t.Fatalf("DeleteListener after revoke status=%d body=%s", statusCode, raw)
	}
	waitWebPortClosed(t, updatedListenerAddr, 5*time.Second)
	statusCode, _, raw = webPost(t, client, baseURL, "ListListeners", token, map[string]any{})
	if statusCode != 200 || strings.Contains(raw, listenerID) {
		t.Fatalf("ListListeners still contains deleted listener: status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, _ = webPost(t, client, baseURL, "DeleteListener", token, map[string]any{"listenerId": listenerID})
	if statusCode != http.StatusNotFound || decoded["code"] != "not_found" {
		t.Fatalf("second DeleteListener status=%d body=%v, want 404 not_found", statusCode, decoded)
	}

	// Edge node metadata is editable until the node is revoked.
	statusCode, decoded, raw = webPost(t, client, baseURL, "CreateEdgeNode", token, map[string]any{
		"name": "edge-e2e", "host": "edge-e2e.example.test", "ttlSeconds": 3600,
	})
	if statusCode != 200 {
		t.Fatalf("CreateEdgeNode status=%d body=%s", statusCode, raw)
	}
	edgeObj, _ := decoded["node"].(map[string]any)
	edgeID, _ := edgeObj["edgeId"].(string)
	if edgeID == "" {
		t.Fatalf("CreateEdgeNode missing edgeId: %s", raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "UpdateEdgeNode", token, map[string]any{
		"edgeId": edgeID, "name": "edge-e2e-renamed", "host": "edge2.example.test",
	})
	if statusCode != 200 {
		t.Fatalf("UpdateEdgeNode status=%d body=%s", statusCode, raw)
	}
	updatedEdge, _ := decoded["node"].(map[string]any)
	if updatedEdge["name"] != "edge-e2e-renamed" || updatedEdge["host"] != "edge2.example.test" {
		t.Fatalf("UpdateEdgeNode returned unexpected node: %s", raw)
	}
	statusCode, _, raw = webPost(t, client, baseURL, "RevokeEdgeNode", token, map[string]any{"edgeId": edgeID})
	if statusCode != 200 {
		t.Fatalf("RevokeEdgeNode status=%d body=%s", statusCode, raw)
	}
	statusCode, decoded, raw = webPost(t, client, baseURL, "UpdateEdgeNode", token, map[string]any{
		"edgeId": edgeID, "name": "nope", "host": "nope.example.test",
	})
	if statusCode != http.StatusPreconditionFailed || decoded["code"] != "failed_precondition" {
		t.Fatalf("UpdateEdgeNode on revoked node status=%d body=%s", statusCode, raw)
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
