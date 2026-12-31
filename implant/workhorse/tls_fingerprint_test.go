package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func TestHTTPCarrierAppliesTLSFingerprint(t *testing.T) {
	clientStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	serverStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	var gotALPN, gotSNI string
	var gotVersion uint16
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			gotALPN = r.TLS.NegotiatedProtocol
			gotVersion = r.TLS.Version
			gotSNI = r.TLS.ServerName
		}
		_, _ = io.WriteString(w, "ok")
	}))
	srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	defer srv.Close()

	cfg := provision.ImplantConfig{
		ListenerID: "lis-tls", ServerURL: srv.URL, ImplantUUID: "imp-tls", KeyID: "key-tls",
		PrivateKey:      base64.StdEncoding.EncodeToString(clientStatic.Private),
		ServerPublicKey: base64.StdEncoding.EncodeToString(serverStatic.Public),
		TLSFingerprint: &provision.TLSFingerprintConfig{
			ALPN: []string{"http/1.1"}, MinVersion: "1.3", MaxVersion: "1.3",
			Curves: []string{"X25519"}, ServerName: "front.example.test",
			DisableSessionTickets: true, DisableHTTP2: true,
		},
	}
	client, err := newImplantClient(cfg)
	if err != nil {
		t.Fatalf("newImplantClient: %v", err)
	}
	data, status, err := client.post(context.Background(), "/v1/handshake", []byte("x"), nil, "")
	if err != nil || status != http.StatusOK || string(data) != "ok" {
		t.Fatalf("post = %q status=%d err=%v", data, status, err)
	}
	if gotALPN != "http/1.1" {
		t.Fatalf("negotiated ALPN = %q", gotALPN)
	}
	if gotVersion != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %x", gotVersion)
	}
	if gotSNI != "front.example.test" {
		t.Fatalf("SNI = %q", gotSNI)
	}
	if client.cfg.TLSFingerprint != nil {
		t.Fatal("in-memory config retained tls_fingerprint")
	}
}
