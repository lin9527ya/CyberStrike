package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

type fakeForwarder struct {
	mu        sync.Mutex
	profiles  []ProfileSnapshot
	forwards  []*pb.EdgeForwardRequest
	telemetry []*pb.EdgeTelemetry
	revoked   bool
}

func (f *fakeForwarder) Profiles() []ProfileSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ProfileSnapshot, len(f.profiles))
	for i, p := range f.profiles {
		out[i] = p
		out[i].GateKey = append([]byte(nil), p.GateKey...)
	}
	return out
}

func (f *fakeForwarder) Forward(_ context.Context, req *pb.EdgeForwardRequest) (*pb.EdgeForwardResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forwards = append(f.forwards, req)
	body := append([]byte("echo:"), req.GetBody()...)
	return &pb.EdgeForwardResponse{RequestId: req.GetRequestId(), StatusCode: 200, Body: body}, nil
}

func (f *fakeForwarder) SendTelemetry(_ context.Context, t *pb.EdgeTelemetry) {
	f.mu.Lock()
	f.telemetry = append(f.telemetry, t)
	f.mu.Unlock()
}

func (f *fakeForwarder) Revoked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.revoked
}

func (f *fakeForwarder) forwardCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forwards)
}

func (f *fakeForwarder) lastForward() *pb.EdgeForwardRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.forwards) == 0 {
		return nil
	}
	return f.forwards[len(f.forwards)-1]
}

func testEdgeProfile(t *testing.T) shaping.Profile {
	t.Helper()
	p := shaping.Profile{
		Hosts:   []string{"127.0.0.1"},
		Methods: []string{"POST"},
		Paths:   []string{"/v2/ingest/events"},
		Gate: shaping.GateSpec{
			TokenIn: shaping.TokenInHeader, TokenHeader: "X-Request-Trace",
			TokenPrefix: "tr-", WindowSec: 120,
		},
		Upstream: shaping.UpstreamSpec{
			ExtraFields:        map[string]any{"app": "desktop-sync"},
			PassthroughHeaders: []string{"X-CS-Transport"},
		},
		Downstream: shaping.DownstreamSpec{ExtraFields: map[string]any{"ok": true}},
		Chaff:      shaping.ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: shaping.AlphabetAlnum},
	}
	if err := p.Normalize(); err != nil {
		t.Fatal(err)
	}
	return p
}

func startTestGateway(t *testing.T, cfg Config, fwd *fakeForwarder) (*Gateway, string) {
	t.Helper()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.TelemetryIntervalSec = 1
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw, err := newGateway(cfg, fwd, logger)
	if err != nil {
		t.Fatalf("newGateway: %v", err)
	}
	if err := gw.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw, gw.Addr()
}

func shapedHTTPRequest(t *testing.T, addr string, p shaping.Profile, key []byte, listener string, version uint32, payload []byte, transportID string) (*http.Request, []byte) {
	t.Helper()
	sreq, err := shaping.EncodeRequest(p, key, listener, version, payload, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if transportID != "" {
		sreq.Header["X-CS-Transport"] = transportID
	}
	u := "https://" + addr + sreq.Path
	if sreq.Query != "" {
		u += "?" + sreq.Query
	}
	req, err := http.NewRequest(sreq.Method, u, bytes.NewReader(sreq.Body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = sreq.Host
	for k, v := range sreq.Header {
		req.Header.Set(k, v)
	}
	return req, payload
}

func httpClientFor(t *testing.T, h2 bool) *http.Client {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: h2,
	}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestGatewayHTTP1AndHTTP2Admission(t *testing.T) {
	profile := testEdgeProfile(t)
	key := bytes.Repeat([]byte{0x21}, 32)
	fwd := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "saas", ListenerID: "listener-1", Version: 1, Spec: profile, GateKey: key}}}
	gw, addr := startTestGateway(t, Config{EdgeID: "edge-1", BackhaulAddr: "unused"}, fwd)
	secret := []byte("opaque-l2-ciphertext\x00\xff")

	for _, h2 := range []bool{false, true} {
		name := "http1.1"
		if h2 {
			name = "http2"
		}
		t.Run(name, func(t *testing.T) {
			req, _ := shapedHTTPRequest(t, addr, profile, key, "listener-1", 1, secret, "transport-abc")
			resp, err := httpClientFor(t, h2).Do(req)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status=%d body=%s", resp.StatusCode, body)
			}
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("expected HTTP/2, got %s", resp.Proto)
			}
			if !h2 && resp.ProtoMajor != 1 {
				t.Fatalf("expected HTTP/1.1, got %s", resp.Proto)
			}
			got, err := shaping.DecodeResponsePayload(profile, body)
			if err != nil {
				t.Fatalf("decode response %q: %v", body, err)
			}
			if !bytes.Equal(got, append([]byte("echo:"), secret...)) {
				t.Fatalf("decoded response = %q", got)
			}
			fr := fwd.lastForward()
			if fr == nil || !bytes.Equal(fr.GetBody(), secret) {
				t.Fatalf("backhaul received %+v", fr)
			}
			if fr.GetPath() != "/v1/poll" {
				t.Fatalf("poll path = %q", fr.GetPath())
			}
			if !strings.EqualFold(fr.GetHeaders()["X-Cs-Transport"], "transport-abc") &&
				!strings.EqualFold(fr.GetHeaders()["X-CS-Transport"], "transport-abc") {
				t.Fatalf("transport header not forwarded: %v", fr.GetHeaders())
			}
			fp := gw.fpStore.get(fr.GetRemoteAddr())
			if fp == "unknown" || len(fp) != 32 {
				t.Fatalf("JA3 fingerprint not recorded: %q", fp)
			}
		})
	}
	if fwd.forwardCount() != 2 {
		t.Fatalf("forward count = %d, want 2", fwd.forwardCount())
	}
}

func TestGatewayDecoyReplayFenceAndFingerprint(t *testing.T) {
	profile := testEdgeProfile(t)
	key := bytes.Repeat([]byte{0x31}, 32)
	fwd := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "saas", ListenerID: "listener-1", Version: 1, Spec: profile, GateKey: key}}}
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("decoy-upstream:" + r.Host))
	}))
	defer decoy.Close()
	gw, addr := startTestGateway(t, Config{EdgeID: "edge-1", BackhaulAddr: "unused", DecoyURL: decoy.URL}, fwd)
	client := httpClientFor(t, false)

	// Valid request first, so we learn this Go client's JA3 fingerprint and
	// the edge's dynamic remote address.
	secret := []byte("valid-secret")
	req, _ := shapedHTTPRequest(t, addr, profile, key, "listener-1", 1, secret, "")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || bytes.Contains(body, []byte("decoy-upstream")) {
		t.Fatalf("valid request not admitted: %d %s", resp.StatusCode, body)
	}
	if fwd.forwardCount() != 1 {
		t.Fatalf("forward count=%d", fwd.forwardCount())
	}
	fp := gw.fpStore.get(fwd.lastForward().GetRemoteAddr())
	if fp == "unknown" {
		t.Fatal("unknown JA3 for valid client")
	}

	// Same request replayed byte-for-byte must hit the decoy.
	req2, _ := shapedHTTPRequest(t, addr, profile, key, "listener-1", 1, secret, "")
	_ = req2
	// Replay the exact token + body from req (http.Request body was consumed);
	// rebuild is impossible because the token is random, so capture a fresh
	// request body and send it twice sequentially.
	req3, _ := shapedHTTPRequest(t, addr, profile, key, "listener-1", 1, []byte("replay-me"), "")
	bodyBytes := readRequestBody(t, req3)
	req3.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	resp, err = client.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if bytes.Contains(body, []byte("decoy-upstream")) {
		t.Fatalf("first replay pair unexpectedly decoy: %s", body)
	}
	req4 := req3.Clone(context.Background())
	req4.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	resp, err = client.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("decoy-upstream")) {
		t.Fatalf("replayed request not sent to decoy: %d %s", resp.StatusCode, body)
	}

	// Invalid gate token goes to the same decoy path.
	reqBad, _ := shapedHTTPRequest(t, addr, profile, key, "listener-1", 1, []byte("bad"), "")
	reqBad.Header.Set("X-Request-Trace", "tr-000000000000000000000000000000000000000000000000")
	resp, err = client.Do(reqBad)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(body, []byte("decoy-upstream")) {
		t.Fatalf("bad token not decoy: %s", body)
	}

	// Blocked JA3: a separate edge with this client's fingerprint denied.
	fwd2 := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "saas", ListenerID: "listener-1", Version: 1, Spec: profile, GateKey: key}}}
	_, addr2 := startTestGateway(t, Config{EdgeID: "edge-2", BackhaulAddr: "unused", BlockedJA3: []string{fp}, DecoyURL: decoy.URL}, fwd2)
	reqFP, _ := shapedHTTPRequest(t, addr2, profile, key, "listener-1", 1, []byte("fp"), "")
	resp, err = client.Do(reqFP)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(body, []byte("decoy-upstream")) || fwd2.forwardCount() != 0 {
		t.Fatalf("blocked JA3 was admitted: body=%s forwards=%d", body, fwd2.forwardCount())
	}

	// Blocked CIDR: loopback request denied before backhaul.
	fwd3 := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "saas", ListenerID: "listener-1", Version: 1, Spec: profile, GateKey: key}}}
	_, addr3 := startTestGateway(t, Config{EdgeID: "edge-3", BackhaulAddr: "unused", BlockedCIDRs: []string{"127.0.0.0/8"}}, fwd3)
	reqGeo, _ := shapedHTTPRequest(t, addr3, profile, key, "listener-1", 1, []byte("geo"), "")
	resp, err = client.Do(reqGeo)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(body, []byte("<!doctype html>")) || fwd3.forwardCount() != 0 {
		t.Fatalf("blocked CIDR was admitted: body=%s forwards=%d", body, fwd3.forwardCount())
	}
}

func readRequestBody(t *testing.T, r *http.Request) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, r.Body); err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	return buf.Bytes()
}

func TestGatewayWebSocketCarrier(t *testing.T) {
	profile := testEdgeProfile(t)
	profile.Methods = []string{"GET"}
	profile.Paths = []string{"/ws/events"}
	profile.Gate.TokenIn = shaping.TokenInQuery
	profile.Gate.TokenParam = "trace"
	profile.Gate.TokenHeader = ""
	if err := profile.Normalize(); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x41}, 32)
	fwd := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "ws", ListenerID: "listener-ws", Version: 1, Spec: profile, GateKey: key}}}
	_, addr := startTestGateway(t, Config{EdgeID: "edge-ws", BackhaulAddr: "unused"}, fwd)

	sreq, err := shaping.EncodeRequest(profile, key, "listener-ws", 1, []byte("ws-secret"), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	urlStr := "wss://" + addr + sreq.Path + "?" + sreq.Query
	conn, resp, err := dialer.Dial(urlStr, http.Header{"Content-Type": {sreq.Header["Content-Type"]}})
	if err != nil {
		if resp != nil {
			t.Fatalf("ws dial: %v (status %d)", err, resp.StatusCode)
		}
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, sreq.Body); err != nil {
		t.Fatal(err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	got, err := shaping.DecodeResponsePayload(profile, msg)
	if err != nil {
		t.Fatalf("decode ws response %q: %v", msg, err)
	}
	if !bytes.Equal(got, []byte("echo:ws-secret")) {
		t.Fatalf("ws response = %q", got)
	}
	fr := fwd.lastForward()
	if fr == nil || !bytes.Equal(fr.GetBody(), []byte("ws-secret")) || fr.GetPath() != "/v1/handshake" {
		t.Fatalf("ws forward = %+v", fr)
	}

	// Invalid WS token must not upgrade: uniform decoy HTML response.
	badConn, badResp, err := dialer.Dial("wss://"+addr+sreq.Path+"?trace=tr-bad", nil)
	if err == nil {
		badConn.Close()
		t.Fatal("invalid WS token upgraded")
	}
	if badResp == nil || badResp.StatusCode != 200 || !strings.Contains(badResp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("WS failure was not decoy: resp=%v err=%v", badResp, err)
	}
}

func TestGatewayWebSocketImplantActionFrames(t *testing.T) {
	profile := testEdgeProfile(t)
	profile.Methods = []string{"GET"}
	profile.Paths = []string{"/ws/events"}
	profile.Gate.TokenIn = shaping.TokenInQuery
	profile.Gate.TokenParam = "trace"
	profile.Gate.TokenHeader = ""
	if err := profile.Normalize(); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	fwd := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "ws-action", ListenerID: "listener-ws", Version: 1, Spec: profile, GateKey: key}}}
	_, addr := startTestGateway(t, Config{EdgeID: "edge-ws-action", BackhaulAddr: "unused"}, fwd)

	dial := func() *websocket.Conn {
		t.Helper()
		token, _, err := shaping.GenerateGateToken(profile, key, "listener-ws", 1, time.Now().UTC())
		if err != nil {
			t.Fatalf("generate gate token: %v", err)
		}
		dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		conn, resp, err := dialer.Dial("wss://"+addr+profile.Paths[0]+"?trace="+token, nil)
		if err != nil {
			if resp != nil {
				t.Fatalf("ws dial: %v (status %d)", err, resp.StatusCode)
			}
			t.Fatalf("ws dial: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	headerValue := func(h map[string]string, name string) string {
		for k, v := range h {
			if strings.EqualFold(k, name) {
				return v
			}
		}
		return ""
	}

	conn := dial()

	// Handshake action frame: 0x01 + HandshakeMessage bytes.
	hsBody := []byte("handshake-message-bytes")
	hsFrame := append([]byte{1}, hsBody...)
	sreq, err := shaping.EncodeRequest(profile, key, "listener-ws", 1, hsFrame, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, sreq.Body); err != nil {
		t.Fatalf("write handshake frame: %v", err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read handshake reply: %v", err)
	}
	got, err := shaping.DecodeResponsePayload(profile, msg)
	if err != nil {
		t.Fatalf("decode handshake reply %q: %v", msg, err)
	}
	if !bytes.Equal(got, append([]byte("echo:"), hsBody...)) {
		t.Fatalf("handshake ws reply = %q", got)
	}
	fr := fwd.lastForward()
	if fr == nil || fr.GetPath() != "/v1/ws" {
		t.Fatalf("handshake forward = %+v", fr)
	}
	if act := headerValue(fr.GetHeaders(), "X-CS-WS-Action"); act != "handshake" {
		t.Fatalf("handshake action header = %q headers=%v", act, fr.GetHeaders())
	}
	if !bytes.Equal(fr.GetBody(), hsBody) {
		t.Fatalf("handshake forwarded body = %q, want action prefix stripped", fr.GetBody())
	}

	// Poll action frame: 0x02 + uint16BE(len(tid)) + tid + SealedEnvelope.
	tid := "transport-123"
	sealed := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	pollFrame := make([]byte, 3+len(tid)+len(sealed))
	pollFrame[0] = 2
	binary.BigEndian.PutUint16(pollFrame[1:3], uint16(len(tid)))
	copy(pollFrame[3:], tid)
	copy(pollFrame[3+len(tid):], sealed)
	sreq, err = shaping.EncodeRequest(profile, key, "listener-ws", 1, pollFrame, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, sreq.Body); err != nil {
		t.Fatalf("write poll frame: %v", err)
	}
	_, msg, err = conn.ReadMessage()
	if err != nil {
		t.Fatalf("read poll reply: %v", err)
	}
	got, err = shaping.DecodeResponsePayload(profile, msg)
	if err != nil {
		t.Fatalf("decode poll reply %q: %v", msg, err)
	}
	wantPollBody := pollFrame[1:]
	if !bytes.Equal(got, append([]byte("echo:"), wantPollBody...)) {
		t.Fatalf("poll ws reply = %q", got)
	}
	fr = fwd.lastForward()
	if fr == nil || fr.GetPath() != "/v1/ws" {
		t.Fatalf("poll forward = %+v", fr)
	}
	if act := headerValue(fr.GetHeaders(), "X-CS-WS-Action"); act != "poll" {
		t.Fatalf("poll action header = %q headers=%v", act, fr.GetHeaders())
	}
	// The transportID length prefix stays in the body for the backhaul
	// handler to parse when X-CS-WS-Action is set.
	if !bytes.Equal(fr.GetBody(), wantPollBody) {
		t.Fatalf("poll forwarded body = %x, want %x", fr.GetBody(), wantPollBody)
	}
}

func TestReplayGuardAndProfileRotate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	g := newReplayGuard()
	g.now = func() time.Time { return now }
	if g.Seen("token-1") {
		t.Fatal("first token seen flagged replay")
	}
	if !g.Seen("token-1") {
		t.Fatal("replayed token not flagged")
	}
	if g.Seen("token-2") {
		t.Fatal("new token flagged")
	}
	now = now.Add(3 * time.Minute)
	if g.Seen("token-3") {
		t.Fatal("token after rotation flagged")
	}
	// A decoded profile JSON is accepted with defaults.
	raw, _ := json.Marshal(testEdgeProfile(t))
	if p, err := shaping.Parse(raw); err != nil || len(p.Hosts) == 0 {
		t.Fatalf("profile round trip: %v", err)
	}
	_ = fmt.Sprintf("%v", g)
}

func TestGatewayDoHPassthrough(t *testing.T) {
	profile := testEdgeProfile(t)
	key := bytes.Repeat([]byte{0x24}, 32)
	fwd := &fakeForwarder{profiles: []ProfileSnapshot{{ID: "saas", ListenerID: "listener-1", Version: 1, Spec: profile, GateKey: key}}}
	gw, addr := startTestGateway(t, Config{EdgeID: "edge-doh", BackhaulAddr: "unused"}, fwd)
	_ = gw
	dnsBody := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	token, _, err := shaping.GenerateGateToken(profile, key, "listener-1", 1, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/v2/ingest/events", bytes.NewReader(dnsBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = profile.DefaultRequestHost()
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set(profile.Gate.TokenHeader, token)
	resp, err := httpClientFor(t, false).Do(req)
	if err != nil {
		t.Fatalf("doh passthrough request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, append([]byte("echo:"), dnsBody...)) {
		t.Fatalf("doh passthrough response = %d %x", resp.StatusCode, body)
	}
	fr := fwd.lastForward()
	if fr == nil || fr.GetPath() != "/v1/doh" || fr.GetMethod() != http.MethodPost {
		t.Fatalf("doh forward = %+v", fr)
	}
	if !bytes.Equal(fr.GetBody(), dnsBody) {
		t.Fatalf("doh forwarded body = %x, want raw body", fr.GetBody())
	}
	if got := fr.GetHeaders()["Content-Type"]; got != "application/dns-message" {
		t.Fatalf("doh forwarded content-type = %q", got)
	}
}
