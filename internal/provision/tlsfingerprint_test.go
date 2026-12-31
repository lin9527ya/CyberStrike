package provision

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestTLSFingerprintParseValidateApply(t *testing.T) {
	raw := `{
		"alpn":["http/1.1","h2"],
		"min_version":"1.2",
		"max_version":"1.3",
		"cipher_suites":["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
		"curves":["X25519","P-256"],
		"server_name":"cdn.example.com",
		"disable_session_tickets":true,
		"disable_http2":false
	}`
	fp, err := ParseTLSFingerprint([]byte(raw))
	if err != nil {
		t.Fatalf("ParseTLSFingerprint: %v", err)
	}
	if fp.EffectiveHTTP2() != true {
		t.Fatal("h2 ALPN should keep HTTP/2 enabled")
	}
	base := &tls.Config{InsecureSkipVerify: true, ServerName: "original"}
	out, err := fp.Apply(base)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(out.NextProtos) != 2 || out.NextProtos[0] != "http/1.1" || out.NextProtos[1] != "h2" {
		t.Fatalf("ALPN = %v", out.NextProtos)
	}
	if out.MinVersion != tls.VersionTLS12 || out.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions = %x..%x", out.MinVersion, out.MaxVersion)
	}
	if len(out.CipherSuites) != 1 || out.CipherSuites[0] != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("cipher suites = %v", out.CipherSuites)
	}
	if len(out.CurvePreferences) != 2 || out.CurvePreferences[0] != tls.X25519 || out.CurvePreferences[1] != tls.CurveP256 {
		t.Fatalf("curves = %v", out.CurvePreferences)
	}
	if out.ServerName != "cdn.example.com" || !out.SessionTicketsDisabled || !out.InsecureSkipVerify {
		t.Fatalf("server/tickets/tls flags = %+v", out)
	}
	if base.ServerName != "original" || len(base.NextProtos) != 0 {
		t.Fatal("Apply mutated base tls.Config")
	}
	// nil fingerprint clones base unchanged.
	cloned, err := (*TLSFingerprintConfig)(nil).Apply(base)
	if err != nil || cloned.ServerName != "original" || cloned == base {
		t.Fatalf("nil Apply = %+v, %v", cloned, err)
	}
	// HTTP/2 disabled explicitly or by ALPN without h2.
	fp2 := &TLSFingerprintConfig{ALPN: []string{"http/1.1"}}
	if fp2.EffectiveHTTP2() {
		t.Fatal("ALPN without h2 should disable HTTP/2")
	}
	fp3 := &TLSFingerprintConfig{DisableHTTP2: true}
	if fp3.EffectiveHTTP2() {
		t.Fatal("disable_http2 should disable HTTP/2")
	}
}

func TestTLSFingerprintRejectsInvalid(t *testing.T) {
	bad := []string{
		`{"unknown_field":1}`,
		`{"alpn":[""]}`,
		`{"alpn":["h2","h2"]}`,
		`{"min_version":"1.1"}`,
		`{"min_version":"1.3","max_version":"1.2"}`,
		`{"cipher_suites":["TLS_AES_128_GCM_SHA256"]}`,
		`{"cipher_suites":["NOT_A_SUITE"]}`,
		`{"curves":["P-999"]}`,
		`{"curves":["X25519","X25519"]}`,
		`{"server_name":"bad name"}`,
		`{"alpn":["h2"]} trailing`,
		`not json`,
	}
	for _, raw := range bad {
		if _, err := ParseTLSFingerprint([]byte(raw)); err == nil {
			t.Errorf("invalid fingerprint accepted: %s", raw)
		}
	}
	if _, err := ParseTLSFingerprint([]byte(`{}`)); err != nil {
		t.Fatalf("empty fingerprint rejected: %v", err)
	}
	err := (&TLSFingerprintConfig{CipherSuites: []string{"TLS_CHACHA20_POLY1305_SHA256"}}).Validate()
	if err == nil || !strings.Contains(err.Error(), "TLS 1.3") {
		t.Fatalf("TLS1.3 cipher error = %v", err)
	}
}
