package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestValidateMCPListen(t *testing.T) {
	cases := []struct {
		name    string
		addr    string
		cert    string
		key     string
		wantErr bool
	}{
		{"loopback http ok", "127.0.0.1:7448", "", "", false},
		{"ipv6 loopback ok", "[::1]:7448", "", "", false},
		{"localhost ok", "localhost:7448", "", "", false},
		{"non-loopback without tls rejected", "0.0.0.0:7448", "", "", true},
		{"non-loopback ip without tls rejected", "192.168.1.10:7448", "", "", true},
		{"half tls config rejected", "127.0.0.1:7448", "cert.pem", "", true},
		{"non-loopback with tls allowed", "0.0.0.0:7448", "cert.pem", "key.pem", false},
		{"bad addr rejected", "not-an-addr", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateMCPListen(tc.addr, tc.cert, tc.key)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateMCPListen(%q,%q,%q) err=%v, wantErr=%v", tc.addr, tc.cert, tc.key, err, tc.wantErr)
			}
		})
	}
}

func TestWithMCPAuthToken(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := withMCPAuth(next, "secret-token")

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status=%d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status=%d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid token status=%d, want 204", rec.Code)
	}

	// Empty token disables auth wrapping.
	open := withMCPAuth(next, "")
	req = httptest.NewRequest(http.MethodPost, "/", nil)
	rec = httptest.NewRecorder()
	open.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("unauthenticated handler status=%d, want 204", rec.Code)
	}
}
