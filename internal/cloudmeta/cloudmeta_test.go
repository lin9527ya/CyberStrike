package cloudmeta

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateEndpointAndProvider(t *testing.T) {
	valid := map[string]string{
		"http://169.254.169.254":           "http://169.254.169.254",
		"http://169.254.169.254/":          "http://169.254.169.254",
		"http://127.0.0.1:8080/":           "http://127.0.0.1:8080",
		"https://localhost:8443":           "https://localhost:8443",
		"http://[::1]:8080":                "http://[::1]:8080",
		"http://[fd00:ec2::254]":           "http://[fd00:ec2::254]",
		"https://metadata.google.internal": "https://metadata.google.internal",
		"http://169.254.10.20":             "http://169.254.10.20",
		"http://127.10.20.30":              "http://127.10.20.30",
		"":                                 "",
	}
	for raw, want := range valid {
		got, err := ValidateEndpoint(raw)
		if err != nil || got != want {
			t.Errorf("ValidateEndpoint(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, bad := range []string{
		"http://example.com",
		"http://192.168.1.10",
		"http://10.0.0.1",
		"ftp://127.0.0.1",
		"http://user:pass@127.0.0.1",
		"http://127.0.0.1/?x=1",
		"http://127.0.0.1/#frag",
		"http://127.0.0.1/metadata",
		"http://",
		"http://127.0.0.1:99999",
		"not-a-url",
		"http://" + strings.Repeat("a", 520) + ".test",
	} {
		if got, err := ValidateEndpoint(bad); err == nil {
			t.Errorf("ValidateEndpoint(%q) accepted as %q", bad, got)
		}
	}
	for raw, want := range map[string]string{"": "auto", "AUTO": "auto", "aws": "aws", " GCP ": "gcp", "azure": "azure"} {
		if got, ok := ValidProvider(raw); !ok || got != want {
			t.Errorf("ValidProvider(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	if _, ok := ValidProvider("digitalocean"); ok {
		t.Error("unknown provider accepted")
	}
}

func TestCollectAWSIMDSv2AndFallback(t *testing.T) {
	const token = "aws-token-123"
	requireToken := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "21600" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(token + "\n"))
		case "/latest/meta-data/instance-id":
			if requireToken && r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("i-0abc123\n"))
		case "/latest/meta-data/placement/availability-zone":
			if requireToken && r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("us-east-1b\n"))
		case "/latest/meta-data/iam/security-credentials/":
			if requireToken && r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte("lab-role\n"))
		case "/latest/meta-data/iam/security-credentials/lab-role":
			if requireToken && r.Header.Get("X-aws-ec2-metadata-token") != token {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code":            "Success",
				"Type":            "AWS-HMAC",
				"AccessKeyId":     "ASIAEXAMPLE",
				"SecretAccessKey": "secret-example",
				"Token":           "session-token-example",
				"Expiration":      "2027-01-01T12:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Collect(context.Background(), "aws", srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("Collect aws: %v", err)
	}
	if res["provider"] != "aws" || res["instance_id"] != "i-0abc123" || res["availability_zone"] != "us-east-1b" ||
		res["role"] != "lab-role" || res["credentials_present"] != true || res["endpoint"] != srv.URL {
		t.Fatalf("aws result = %#v", res)
	}
	creds, ok := res["credentials"].(map[string]any)
	if !ok || creds["access_key_id"] != "ASIAEXAMPLE" || creds["secret_access_key"] != "secret-example" ||
		creds["session_token"] != "session-token-example" || creds["token_type"] != "AWS-HMAC" ||
		creds["expiration"] != "2027-01-01T12:00:00Z" || creds["code"] != "Success" {
		t.Fatalf("aws credentials = %#v", res["credentials"])
	}

	// IMDSv1 fallback: token endpoint 405, metadata accepts requests without a token.
	requireToken = false
	srvV1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		case "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte("i-v1"))
		case "/latest/meta-data/iam/security-credentials/":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvV1.Close()
	resV1, err := Collect(context.Background(), "aws", srvV1.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("Collect aws v1: %v", err)
	}
	if resV1["instance_id"] != "i-v1" || resV1["credentials_present"] != false || resV1["role"] != "" {
		t.Fatalf("aws v1 result = %#v", resV1)
	}
	if _, exists := resV1["credentials"]; exists {
		t.Fatalf("aws v1 no-role result unexpectedly has credentials: %#v", resV1)
	}
}

func TestCollectGCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing Metadata-Flavor", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/id":
			_, _ = w.Write([]byte("gcp-instance-42"))
		case "/computeMetadata/v1/instance/zone":
			_, _ = w.Write([]byte("projects/123/zones/us-central1-a"))
		case "/computeMetadata/v1/instance/service-accounts/default/email":
			_, _ = w.Write([]byte("svc@example-project.iam.gserviceaccount.com"))
		case "/computeMetadata/v1/instance/service-accounts/default/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29.example-token",
				"expires_in":   3599,
				"token_type":   "Bearer",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Collect(context.Background(), "gcp", srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("Collect gcp: %v", err)
	}
	if res["provider"] != "gcp" || res["instance_id"] != "gcp-instance-42" || res["zone"] != "us-central1-a" ||
		res["service_account"] != "svc@example-project.iam.gserviceaccount.com" || res["credentials_present"] != true {
		t.Fatalf("gcp result = %#v", res)
	}
	creds, ok := res["credentials"].(map[string]any)
	if !ok || creds["access_token"] != "ya29.example-token" || creds["token_type"] != "Bearer" || creds["expires_in"] != int64(3599) {
		t.Fatalf("gcp credentials = %#v", res["credentials"])
	}
}

func TestCollectAzure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			http.Error(w, "missing Metadata header", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/metadata/instance/compute":
			if r.URL.Query().Get("api-version") != "2021-02-01" {
				http.Error(w, "bad api version", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vmId":              "vm-azure-1",
				"name":              "az-vm-1",
				"location":          "eastus",
				"resourceGroupName": "rg-lab",
				"subscriptionId":    "sub-123",
			})
		case "/metadata/identity/oauth2/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "eyJ.azure-token",
				"expires_on":    "1800000000",
				"expires_in":    "3599",
				"token_type":    "Bearer",
				"resource":      "https://management.azure.com/",
				"refresh_token": "refresh-example",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Collect(context.Background(), "azure", srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("Collect azure: %v", err)
	}
	if res["provider"] != "azure" || res["instance_id"] != "vm-azure-1" || res["name"] != "az-vm-1" ||
		res["location"] != "eastus" || res["resource_group"] != "rg-lab" || res["subscription_id"] != "sub-123" ||
		res["credentials_present"] != true {
		t.Fatalf("azure result = %#v", res)
	}
	creds, ok := res["credentials"].(map[string]any)
	if !ok || creds["access_token"] != "eyJ.azure-token" || creds["expires_on"] != "1800000000" ||
		creds["expires_in"] != "3599" || creds["resource"] != "https://management.azure.com/" ||
		creds["refresh_token"] != "refresh-example" {
		t.Fatalf("azure credentials = %#v", res["credentials"])
	}

	// Missing identity: token endpoint 400 -> metadata still returned without credentials.
	srvNoIdentity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata/instance/compute":
			_, _ = w.Write([]byte(`{"vmId":"vm-no-id","name":"n","location":"westus"}`))
		case "/metadata/identity/oauth2/token":
			http.Error(w, "no identity", http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srvNoIdentity.Close()
	noIdent, err := Collect(context.Background(), "azure", srvNoIdentity.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("Collect azure no identity: %v", err)
	}
	if noIdent["credentials_present"] != false || noIdent["instance_id"] != "vm-no-id" {
		t.Fatalf("azure no identity result = %#v", noIdent)
	}
	if _, exists := noIdent["credentials"]; exists {
		t.Fatalf("azure no identity result has credentials: %#v", noIdent)
	}
}

func TestCollectAutoAndErrors(t *testing.T) {
	// Auto probe skips AWS 404s and lands on GCP.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/id":
			if r.Header.Get("Metadata-Flavor") != "Google" {
				http.Error(w, "bad header", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte("auto-gcp"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	res, err := Collect(context.Background(), "auto", srv.URL, 3*time.Second)
	if err != nil {
		t.Fatalf("auto collect: %v", err)
	}
	if res["provider"] != "gcp" || res["instance_id"] != "auto-gcp" || res["credentials_present"] != false {
		t.Fatalf("auto result = %#v", res)
	}

	// Redirects are refused.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	defer redir.Close()
	if _, err := Collect(context.Background(), "aws", redir.URL, 3*time.Second); err == nil {
		t.Fatal("redirected metadata endpoint accepted")
	}

	// External hosts, bad provider and bad timeout are rejected.
	if _, err := Collect(context.Background(), "aws", "http://example.com", 3*time.Second); err == nil {
		t.Fatal("external endpoint accepted")
	}
	if _, err := Collect(context.Background(), "bogus", "", 3*time.Second); err == nil {
		t.Fatal("bad provider accepted")
	}
	if _, err := Collect(context.Background(), "aws", srv.URL, 10*time.Millisecond); err == nil {
		t.Fatal("timeout below minimum accepted")
	}
	// All providers failing surfaces an auto-detect error.
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer notFound.Close()
	if _, err := Collect(context.Background(), "auto", notFound.URL, 3*time.Second); err == nil {
		t.Fatal("auto-detect with no provider succeeded")
	}
}
