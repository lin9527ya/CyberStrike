package shaping

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testProfile() Profile {
	return Profile{
		Hosts:   []string{"127.0.0.1", "metrics.cdn-edge-example.com"},
		Methods: []string{"POST"},
		Paths:   []string{"/v2/ingest/events"},
		Gate:    GateSpec{TokenIn: TokenInHeader, TokenHeader: "X-Request-Trace", TokenPrefix: "tr-", WindowSec: 120},
		Upstream: UpstreamSpec{
			ExtraFields: map[string]any{"app": "desktop-sync"},
		},
		Downstream: DownstreamSpec{
			ExtraFields: map[string]any{"ok": true},
		},
		Chaff: ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: AlphabetAlnum},
	}
}

func TestProfileNormalizeAndRoundTrip(t *testing.T) {
	p := testProfile()
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if p.Gate.SkewSlices != 1 || p.Upstream.PayloadField != "meta" || p.Downstream.PayloadField != "cursor" {
		t.Fatalf("defaults not applied: %+v", p)
	}
	key := bytes.Repeat([]byte{0x33}, 32)
	listener := "01LISTENER"
	secret := []byte("opaque L2 ciphertext bytes \x00\xff")
	now := time.Unix(1_800_000_000, 0)

	req, err := EncodeRequest(p, key, listener, 2, secret, now)
	if err != nil {
		t.Fatalf("EncodeRequest: %v", err)
	}
	if req.Method != "POST" || req.Path != "/v2/ingest/events" || req.Host != "127.0.0.1" {
		t.Fatalf("unexpected outer request: %+v", req)
	}
	if !strings.HasPrefix(req.Header["X-Request-Trace"], "tr-") || len(req.Header["X-Request-Trace"]) != 3+48 {
		t.Fatalf("bad token %q", req.Header["X-Request-Trace"])
	}
	if bytes.Contains(req.Body, secret) {
		t.Fatal("shaped body contains raw payload")
	}
	var fields map[string]any
	if err := json.Unmarshal(req.Body, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["app"] != "desktop-sync" || fields["ts"] == nil {
		t.Fatalf("extra/timestamp fields missing: %v", fields)
	}
	pad, _ := fields["pad"].(string)
	if len(pad) < 8 || len(pad) > 24 {
		t.Fatalf("chaff length %d out of bounds", len(pad))
	}
	// Gate token verifies at now and within the skew window.
	token := req.Header["X-Request-Trace"]
	if _, ok := VerifyGateToken(p, key, listener, 2, token, now); !ok {
		t.Fatal("valid token rejected")
	}
	if _, ok := VerifyGateToken(p, key, listener, 2, token, now.Add(120*time.Second)); !ok {
		t.Fatal("token rejected in adjacent skew slice")
	}
	if _, ok := VerifyGateToken(p, key, listener, 2, token, now.Add(10*time.Minute)); ok {
		t.Fatal("expired token accepted")
	}
	if _, ok := VerifyGateToken(p, key, listener, 3, token, now); ok {
		t.Fatal("token accepted for wrong profile version")
	}
	if _, ok := VerifyGateToken(p, bytes.Repeat([]byte{0x44}, 32), listener, 2, token, now); ok {
		t.Fatal("token accepted with wrong gate key")
	}
	if got := GateTokenFromRequest(p, http.Header{"X-Request-Trace": {token}}, nil, ""); got != token {
		t.Fatalf("GateTokenFromRequest header = %q", got)
	}

	decoded, err := DecodeRequestPayload(p, req.Body)
	if err != nil || !bytes.Equal(decoded, secret) {
		t.Fatalf("DecodeRequestPayload = %q, %v", decoded, err)
	}

	status, headers, respBody, err := EncodeResponse(p, secret, now)
	if err != nil {
		t.Fatalf("EncodeResponse: %v", err)
	}
	if status != 200 || headers["Content-Type"] != "application/json; charset=utf-8" {
		t.Fatalf("response meta: %d %v", status, headers)
	}
	if bytes.Contains(respBody, secret) {
		t.Fatal("shaped response contains raw payload")
	}
	gotResp, err := DecodeResponsePayload(p, respBody)
	if err != nil || !bytes.Equal(gotResp, secret) {
		t.Fatalf("DecodeResponsePayload = %q, %v", gotResp, err)
	}
}

func TestQueryTokenAndProfileValidation(t *testing.T) {
	p := testProfile()
	p.Gate.TokenIn = TokenInQuery
	p.Gate.TokenParam = "trace"
	p.Methods = append(p.Methods, "GET")
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1_800_000_060, 0)
	req, err := EncodeRequest(p, key, "listener", 1, []byte("cipher"), now)
	if err != nil {
		t.Fatal(err)
	}
	if req.Query == "" || req.Header["X-Request-Trace"] != "" {
		t.Fatalf("query token placement wrong: %+v", req)
	}
	q, err := url.ParseQuery(req.Query)
	if err != nil {
		t.Fatal(err)
	}
	token := q.Get("trace")
	if _, ok := VerifyGateToken(p, key, "listener", 1, token, now); !ok {
		t.Fatal("query token rejected")
	}
	if !p.HostAllowed("127.0.0.1:9443") || !p.HostAllowed("METRICS.CDN-EDGE-EXAMPLE.COM.") {
		t.Fatal("host binding rejected valid host")
	}
	if p.HostAllowed("evil.example") {
		t.Fatal("host binding accepted unknown host")
	}

	bad := []string{
		`{"hosts":[]}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["no-slash"]}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["/x"],"gate":{"window_sec":5}}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["/x"],"upstream":{"payload_field":"a","chaff_field":"a"}}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["/x"],"upstream":{"encoding":"rot13"}}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["/x"],"downstream":{"status_code":500}}`,
		`{"hosts":["h"],"methods":["POST"],"paths":["/x"],"chaff":{"min_bytes":100,"max_bytes":10}}`,
	}
	for _, raw := range bad {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("invalid profile accepted: %s", raw)
		}
	}
}
