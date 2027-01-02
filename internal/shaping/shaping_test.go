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

func headerFromMap(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

func TestHeaderCookieQueryPlacementsAndRandomRoutes(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Unix(1_800_000_000, 0)
	secret := []byte("opaque carrier payload \x00\xff")
	// Upstream header + downstream header.
	p := Profile{
		Hosts: []string{"edge.example", "alt.example"}, Methods: []string{"POST", "GET"},
		Paths: []string{"/sync", "/events"}, RouteMode: "random",
		Gate: GateSpec{TokenIn: TokenInHeader, TokenHeader: "X-Request-Trace", TokenPrefix: "tr-", WindowSec: 120},
		Upstream: UpstreamSpec{Placement: PlacementHeader, Encoding: EncodingBase64Std,
			ExtraFields: map[string]any{"app": "sync"}},
		Downstream: DownstreamSpec{Placement: PlacementHeader, Encoding: EncodingHex,
			ExtraFields: map[string]any{"ok": true}},
		Chaff: ChaffSpec{MinBytes: 4, MaxBytes: 8},
	}
	if err := p.Normalize(); err != nil {
		t.Fatalf("Normalize header: %v", err)
	}
	if p.Upstream.PayloadField != "X-Cs-Data" || p.Downstream.PayloadField != "X-Cs-Reply" {
		t.Fatalf("header defaults: %+v / %+v", p.Upstream.PayloadField, p.Downstream.PayloadField)
	}
	methods, paths, hosts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := 0; i < 64; i++ {
		req, err := EncodeRequest(p, key, "listener", 2, secret, now)
		if err != nil {
			t.Fatalf("EncodeRequest header: %v", err)
		}
		methods[req.Method] = true
		paths[req.Path] = true
		hosts[req.Host] = true
		if len(req.Body) != 0 {
			t.Fatalf("header placement body = %q, want empty", req.Body)
		}
		if _, ok := req.Header["X-Cs-Data"]; !ok {
			t.Fatalf("missing payload header: %v", req.Header)
		}
		got, err := DecodeRequest(p, headerFromMap(req.Header), req.Query, req.Body)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("DecodeRequest header = %q, %v", got, err)
		}
	}
	if len(methods) != 2 || len(paths) != 2 || len(hosts) != 2 {
		t.Fatalf("random routes not all selected: methods=%v paths=%v hosts=%v", methods, paths, hosts)
	}
	if _, err := DryRunProfile(p, secret, now); err != nil {
		t.Fatalf("DryRunProfile header: %v", err)
	}
	status, headers, respBody, err := EncodeResponse(p, secret, now)
	if err != nil || status != 200 || len(respBody) != 0 {
		t.Fatalf("EncodeResponse header status=%d body=%d err=%v", status, len(respBody), err)
	}
	if _, ok := headers["X-Cs-Reply"]; !ok {
		t.Fatalf("missing response payload header: %v", headers)
	}
	gotResp, err := DecodeResponse(p, headerFromMap(headers), respBody)
	if err != nil || !bytes.Equal(gotResp, secret) {
		t.Fatalf("DecodeResponse header = %q, %v", gotResp, err)
	}

	// Cookie placement upstream and downstream.
	pc := p
	pc.RouteMode = ""
	pc.Upstream = UpstreamSpec{Placement: PlacementCookie, Encoding: EncodingBase64URL}
	pc.Downstream = DownstreamSpec{Placement: PlacementCookie, Encoding: EncodingHex}
	if err := pc.Normalize(); err != nil {
		t.Fatalf("Normalize cookie: %v", err)
	}
	if _, err := DryRunProfile(pc, secret, now); err != nil {
		t.Fatalf("DryRunProfile cookie: %v", err)
	}
	req, err := EncodeRequest(pc, key, "listener", 2, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if req.Header["Cookie"] == "" || len(req.Body) != 0 {
		t.Fatalf("cookie request: %+v", req)
	}
	got, err := DecodeRequest(pc, headerFromMap(req.Header), req.Query, req.Body)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("DecodeRequest cookie = %q, %v", got, err)
	}
	_, cookieHeaders, cookieBody, err := EncodeResponse(pc, secret, now)
	if err != nil || cookieHeaders["Set-Cookie"] == "" || len(cookieBody) != 0 {
		t.Fatalf("cookie response: %v body=%d err=%v", cookieHeaders, len(cookieBody), err)
	}
	gotResp, err = DecodeResponse(pc, headerFromMap(cookieHeaders), cookieBody)
	if err != nil || !bytes.Equal(gotResp, secret) {
		t.Fatalf("DecodeResponse cookie = %q, %v", gotResp, err)
	}

	// Query placement upstream with query gate token, body downstream.
	pq := p
	pq.RouteMode = ""
	pq.Gate.TokenIn = TokenInQuery
	pq.Gate.TokenParam = "trace"
	pq.Upstream = UpstreamSpec{Placement: PlacementQuery, Encoding: EncodingBase64Std, PayloadField: "p"}
	pq.Downstream = DownstreamSpec{Placement: PlacementJSON, Encoding: EncodingBase64URL}
	if err := pq.Normalize(); err != nil {
		t.Fatalf("Normalize query: %v", err)
	}
	if _, err := DryRunProfile(pq, secret, now); err != nil {
		t.Fatalf("DryRunProfile query: %v", err)
	}
	req, err = EncodeRequest(pq, key, "listener", 2, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(req.Query)
	if err != nil || !q.Has("p") || !q.Has("trace") || len(req.Body) != 0 {
		t.Fatalf("query request: query=%q err=%v header=%v", req.Query, err, req.Header)
	}
	got, err = DecodeRequest(pq, headerFromMap(req.Header), req.Query, req.Body)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("DecodeRequest query = %q, %v", got, err)
	}

	// Validation: placement/collision/route errors.
	bad := []Profile{
		{Hosts: []string{"h"}, Paths: []string{"/x"}, RouteMode: "rotate"},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Downstream: DownstreamSpec{Placement: PlacementQuery}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Upstream: UpstreamSpec{Placement: PlacementHeader, PayloadField: "Content-Type"}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Upstream: UpstreamSpec{Placement: PlacementHeader, PayloadField: "X-Request-Trace"}, Gate: GateSpec{TokenHeader: "X-Request-Trace"}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Upstream: UpstreamSpec{Placement: PlacementCookie, PayloadField: "bad name"}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Upstream: UpstreamSpec{Placement: PlacementQuery, PayloadField: "trace"}, Gate: GateSpec{TokenIn: TokenInQuery, TokenParam: "trace"}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Downstream: DownstreamSpec{Placement: PlacementHeader, PayloadField: "X-Dup", Headers: map[string]string{"x-dup": "v"}}},
		{Hosts: []string{"h"}, Paths: []string{"/x"}, Downstream: DownstreamSpec{Placement: PlacementCookie, Headers: map[string]string{"Set-Cookie": "x=y"}}},
	}
	for i := range bad {
		if err := bad[i].Normalize(); err == nil {
			t.Errorf("invalid profile #%d accepted: %+v", i, bad[i])
		}
	}
}
