package buildfactory

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestBlockedBytes(t *testing.T) {
	if got := blockedBytes(nil); len(got) != 0 {
		t.Fatalf("blockedBytes(nil) len = %d, want 0", len(got))
	}
	got := blockedBytes([]string{"alpha", "beta"})
	if len(got) != 2 || string(got[0]) != "alpha" || string(got[1]) != "beta" {
		t.Fatalf("blockedBytes = %q", got)
	}
}

func TestEmbeddedConfigChecksDetectsDomainAndPrivateKey(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	keyB64 := base64.StdEncoding.EncodeToString(key)
	cfg := map[string]any{
		"server_url":        "https://edge.example.test/base",
		"listener_id":       "lis-0123456789abcdef0123456789abcdef",
		"implant_uuid":      "imp-forbidden-uuid-0123456789abcdef",
		"private_key":       keyB64,
		"server_public_key": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"endpoints": []map[string]any{
			{"url": "wss://backup.example.test", "transport": "ws"},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	blob := base64.StdEncoding.EncodeToString(raw)
	data := append([]byte(">>>"), []byte(blob)...)
	data = append(data, []byte(" "+keyB64+" suffix")...)
	spec := Spec{Hygiene: HygieneSpec{
		ForbiddenDomains: []string{"edge.example.test"},
		ForbiddenStrings: []string{"imp-forbidden-uuid"},
	}}
	checks := embeddedConfigChecks(data, spec)
	if len(checks) != 1 || checks[0].ID != "preflight.embedded_config" || checks[0].Status != "FAIL" {
		t.Fatalf("checks = %+v, want FAIL", checks)
	}
	ev, _ := json.Marshal(checks[0].Evidence)
	msg := string(ev)
	for _, want := range []string{"edge.example.test", "imp-forbidden-uuid", "private_key_base64"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("evidence missing %q: %s", want, msg)
		}
	}

	clean := embeddedConfigChecks([]byte("plain binary without config"), spec)
	if len(clean) != 1 || clean[0].Status != "PASS" {
		t.Fatalf("clean checks = %+v, want PASS", clean)
	}
}
