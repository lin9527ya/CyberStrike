package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func TestRunCloudMetadataValidationAndSuccess(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{
		`{"provider":"digitalocean"}`,
		`{"endpoint":"http://example.com"}`,
		`{"endpoint":"http://127.0.0.1/path"}`,
		`{"timeout_ms":10}`,
		`{"timeout_ms":10001}`,
		`{"unknown":1}`,
		`{"provider":5}`,
	} {
		if _, err := runCapability(ctx, "linux.cloud_metadata", []byte(bad)); err == nil {
			t.Fatalf("invalid cloud_metadata params accepted: %s", bad)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing header", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/id":
			_, _ = w.Write([]byte("go-whoami-instance"))
		case "/computeMetadata/v1/instance/service-accounts/default/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "go-test-token",
				"expires_in":   1200,
				"token_type":   "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	params, _ := json.Marshal(map[string]any{"provider": "gcp", "endpoint": srv.URL, "timeout_ms": 2000})
	res, err := runCapability(ctx, "linux.cloud_metadata", params)
	if err != nil {
		t.Fatalf("cloud_metadata: %v", err)
	}
	if res.typeName != "google.protobuf.Struct" {
		t.Fatalf("payload type = %q", res.typeName)
	}
	st, ok := res.msg.(*structpb.Struct)
	if !ok {
		t.Fatalf("result msg = %T", res.msg)
	}
	m := st.AsMap()
	if m["provider"] != "gcp" || m["instance_id"] != "go-whoami-instance" || m["credentials_present"] != true {
		t.Fatalf("result = %#v", m)
	}
	creds, _ := m["credentials"].(map[string]any)
	if creds["access_token"] != "go-test-token" {
		t.Fatalf("credentials = %#v", m["credentials"])
	}
}
