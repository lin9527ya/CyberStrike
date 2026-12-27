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
	tsLog := filepath.Join(dir, "teamserver.log")
	cmd := m3StartLogged(t, teamserver, []string{
		"--data-dir", filepath.Join(dir, "data"), "--admin-addr", adminAddr,
		"--admin-mtls-addr", "127.0.0.1:0", "--web-addr", webAddr,
		"--implant-addr", implantAddr, "--edge-addr", "127.0.0.1:0",
		"--operator-token", "web-operator-token",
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
	if resp.StatusCode != 200 || !strings.Contains(string(html), "CyberStrike Governance Console") {
		t.Fatalf("web UI not served: status=%d body=%s", resp.StatusCode, html)
	}
	resp, err = client.Get(baseURL + "/ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(js), "cyberstrike.v1.ControlService") {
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
