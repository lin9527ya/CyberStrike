//go:build linux

package e2e

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestM10CloudMetadataCapability(t *testing.T) {
	if testing.Short() {
		t.Skip("M10 cloud metadata e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m10-cloud")

	// Invalid endpoint/provider are rejected before any task is created.
	if out, err := e.ctl("run", sessionID, "linux.cloud_metadata", "--params-json", `{"endpoint":"http://example.com"}`); err == nil {
		t.Fatalf("external metadata endpoint accepted:\n%s", out)
	}

	const token = "e2e-aws-token"
	var tokenRequests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			tokenRequests++
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "21600" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(token))
		case "/latest/meta-data/instance-id":
			if r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("i-e2e-cloud\n"))
		case "/latest/meta-data/placement/availability-zone":
			if r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("us-east-1c\n"))
		case "/latest/meta-data/iam/security-credentials/":
			if r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("e2e-role\n"))
		case "/latest/meta-data/iam/security-credentials/e2e-role":
			if r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":            "Success",
				"Type":            "AWS-HMAC",
				"AccessKeyId":     "ASIA-E2E",
				"SecretAccessKey": "e2e-secret",
				"Token":           "e2e-session-token",
				"Expiration":      "2027-01-02T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	params, _ := json.Marshal(map[string]any{"provider": "aws", "endpoint": srv.URL, "timeout_ms": 3000})
	out := e.mustCtl("run", sessionID, "linux.cloud_metadata", "--params-json", string(params))
	if !strings.Contains(out, "PENDING_APPROVAL") {
		t.Fatalf("cloud metadata should require HITL approval:\n%s", out)
	}
	taskID := m4ParseTaskID(t, out)
	approveOut := e.mustCtl("approvals", "approve", taskID, "--reason", "m10 cloud metadata reviewed")
	if !strings.Contains(approveOut, "QUEUED") {
		t.Fatalf("approval did not queue task:\n%s", approveOut)
	}
	detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 20*time.Second)
	for _, want := range []string{
		`"provider": "aws"`, `"instance_id": "i-e2e-cloud"`, `"availability_zone": "us-east-1c"`,
		`"role": "e2e-role"`, `"credentials_present": true`, `"access_key_id": "ASIA-E2E"`,
		`"secret_access_key": "e2e-secret"`, `"session_token": "e2e-session-token"`,
	} {
		if !strings.Contains(detail, want) {
			t.Fatalf("cloud metadata result missing %q:\n%s", want, detail)
		}
	}
	if tokenRequests == 0 {
		t.Fatal("IMDSv2 token endpoint was not called")
	}
	// Embedding the metadata credentials must never leak into audit/event payloads.
	events := e.mustCtl("events", "--limit", "100")
	if strings.Contains(events, "e2e-secret") || strings.Contains(events, "e2e-session-token") {
		t.Fatalf("cloud metadata credentials leaked into events:\n%s", events)
	}
}
