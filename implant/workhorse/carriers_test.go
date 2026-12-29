package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/cyberstrike/cyberstrike/internal/dohwire"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

func testBeaconProfile(t *testing.T, methods []string, tokenIn string) shaping.Profile {
	t.Helper()
	p := shaping.Profile{
		Hosts:   []string{"beacon.example.test"},
		Methods: methods,
		Paths:   []string{"/api/v2/sync"},
		Gate: shaping.GateSpec{
			TokenIn: tokenIn, TokenHeader: "X-Trace", TokenParam: "trace",
			TokenPrefix: "tr-", WindowSec: 120, SkewSlices: 1,
		},
		Upstream: shaping.UpstreamSpec{
			ExtraFields:        map[string]any{"app": "sync"},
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

func TestPostTCPCarrierFrames(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var got [][]byte
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for i := 0; i < 2; i++ {
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			frame := make([]byte, binary.BigEndian.Uint32(hdr[:]))
			if _, err := io.ReadFull(conn, frame); err != nil {
				return
			}
			mu.Lock()
			got = append(got, append([]byte(nil), frame...))
			mu.Unlock()
			reply := append([]byte{0}, frame...)
			binary.BigEndian.PutUint32(hdr[:], uint32(len(reply)))
			_, _ = conn.Write(hdr[:])
			_, _ = conn.Write(reply)
		}
	}()
	client := &implantClient{endpoints: []endpointState{{URL: "tcp://" + ln.Addr().String(), Transport: "tcp"}}}
	out, status, err := client.post(context.Background(), "/v1/handshake", []byte("hs-body"), nil, "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("tcp handshake status=%d err=%v", status, err)
	}
	wantHS := append([]byte{1}, []byte("hs-body")...)
	if !bytes.Equal(out, wantHS) {
		t.Fatalf("tcp handshake out=%x want=%x", out, wantHS)
	}
	tid := "tid-tcp"
	out, status, err = client.post(context.Background(), "/v1/poll", []byte("poll-body"), nil, tid)
	if err != nil || status != http.StatusOK {
		t.Fatalf("tcp poll status=%d err=%v", status, err)
	}
	wantPoll := make([]byte, 3+len(tid)+len("poll-body"))
	wantPoll[0] = 2
	binary.BigEndian.PutUint16(wantPoll[1:3], uint16(len(tid)))
	copy(wantPoll[3:], tid)
	copy(wantPoll[3+len(tid):], "poll-body")
	if !bytes.Equal(out, wantPoll) {
		t.Fatalf("tcp poll out=%x want=%x", out, wantPoll)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !bytes.Equal(got[0], wantHS) || !bytes.Equal(got[1], wantPoll) {
		t.Fatalf("tcp server frames = %x", got)
	}
	if _, err := tcpCarrierAddress("http://127.0.0.1:1"); err == nil {
		t.Fatal("non-tcp URL accepted")
	}
}

func TestPostDoHCarrierFrames(t *testing.T) {
	var mu sync.Mutex
	var got [][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
			t.Errorf("doh request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Content-Type") != "application/dns-message" {
			t.Errorf("doh content-type = %q", r.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(r.Body)
		id, frame, err := dohwire.DecodeQuery(body)
		if err != nil {
			t.Errorf("decode doh query: %v", err)
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = append(got, append([]byte(nil), frame...))
		mu.Unlock()
		wire, err := dohwire.EncodeResponse(id, append([]byte{0}, frame...))
		if err != nil {
			t.Errorf("encode doh response: %v", err)
			http.Error(w, "bad", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer srv.Close()
	client := &implantClient{
		http:      srv.Client(),
		endpoints: []endpointState{{URL: "doh://" + strings.TrimPrefix(srv.URL, "https://"), Transport: "doh"}},
	}
	out, status, err := client.post(context.Background(), "/v1/handshake", []byte("hs-doh"), nil, "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("doh handshake status=%d err=%v", status, err)
	}
	wantHS := append([]byte{1}, []byte("hs-doh")...)
	if !bytes.Equal(out, wantHS) {
		t.Fatalf("doh handshake out=%x want=%x", out, wantHS)
	}
	tid := "tid-doh"
	out, status, err = client.post(context.Background(), "/v1/poll", []byte("poll-doh"), nil, tid)
	if err != nil || status != http.StatusOK {
		t.Fatalf("doh poll status=%d err=%v", status, err)
	}
	wantPoll := make([]byte, 3+len(tid)+len("poll-doh"))
	wantPoll[0] = 2
	binary.BigEndian.PutUint16(wantPoll[1:3], uint16(len(tid)))
	copy(wantPoll[3:], tid)
	copy(wantPoll[3+len(tid):], "poll-doh")
	if !bytes.Equal(out, wantPoll) {
		t.Fatalf("doh poll out=%x want=%x", out, wantPoll)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !bytes.Equal(got[0], wantHS) || !bytes.Equal(got[1], wantPoll) {
		t.Fatalf("doh server frames = %x", got)
	}
}

func TestPostBeaconHTTPUsesShapingProfile(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	profile := testBeaconProfile(t, []string{http.MethodPost}, shaping.TokenInHeader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/sync" || r.Host != "beacon.example.test" {
			t.Errorf("beacon request = %s %s host=%q", r.Method, r.URL.Path, r.Host)
			http.NotFound(w, r)
			return
		}
		token := r.Header.Get("X-Trace")
		if _, ok := shaping.VerifyGateToken(profile, key, "listener-b", 2, token, time.Now().UTC()); !ok {
			t.Errorf("beacon gate token rejected")
			http.Error(w, "gate", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		payload, err := shaping.DecodeRequestPayload(profile, body)
		if err != nil {
			t.Errorf("beacon decode: %v", err)
			http.Error(w, "decode", http.StatusBadRequest)
			return
		}
		reply := append([]byte("reply:"), payload...)
		if tid := r.Header.Get("X-CS-Transport"); tid != "" {
			reply = append(reply, []byte("|"+tid)...)
		}
		_, headers, respBody, err := shaping.EncodeResponse(profile, reply, time.Now().UTC())
		if err != nil {
			t.Errorf("beacon encode reply: %v", err)
			http.Error(w, "encode", http.StatusInternalServerError)
			return
		}
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		_, _ = w.Write(respBody)
	}))
	defer srv.Close()
	client := &implantClient{
		cfg:            provision.ImplantConfig{ListenerID: "listener-b"},
		http:           srv.Client(),
		edgeKey:        key,
		profile:        &profile,
		profileVersion: 2,
		beacon:         true,
		endpoints:      []endpointState{{URL: srv.URL, Transport: "http"}},
	}
	out, status, err := client.post(context.Background(), "/v1/handshake", []byte("hs"), nil, "")
	if err != nil || status != http.StatusOK || string(out) != "reply:hs" {
		t.Fatalf("beacon handshake status=%d out=%q err=%v", status, out, err)
	}
	out, status, err = client.post(context.Background(), "/v1/poll", []byte("poll"), map[string]string{"X-CS-Transport": "tid-b"}, "tid-b")
	if err != nil || status != http.StatusOK || string(out) != "reply:poll|tid-b" {
		t.Fatalf("beacon poll status=%d out=%q err=%v", status, out, err)
	}
}

func TestPostBeaconWS(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)
	profile := testBeaconProfile(t, []string{http.MethodGet}, shaping.TokenInQuery)
	var mu sync.Mutex
	var got [][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/sync" || r.Host != "beacon.example.test" {
			t.Errorf("beacon ws request path=%q host=%q", r.URL.Path, r.Host)
			http.NotFound(w, r)
			return
		}
		if _, ok := shaping.VerifyGateToken(profile, key, "listener-b", 1, r.URL.Query().Get("trace"), time.Now().UTC()); !ok {
			t.Errorf("beacon ws gate token rejected")
			http.Error(w, "gate", http.StatusNotFound)
			return
		}
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer conn.Close()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			frame, err := shaping.DecodeRequestPayload(profile, msg)
			if err != nil {
				t.Errorf("decode shaped ws message: %v", err)
				return
			}
			mu.Lock()
			got = append(got, append([]byte(nil), frame...))
			mu.Unlock()
			_, _, replyBody, err := shaping.EncodeResponse(profile, append([]byte{0}, frame...), time.Now().UTC())
			if err != nil {
				return
			}
			if err := conn.WriteMessage(websocket.BinaryMessage, replyBody); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	client := &implantClient{
		cfg:            provision.ImplantConfig{ListenerID: "listener-b"},
		http:           srv.Client(),
		edgeKey:        key,
		profile:        &profile,
		profileVersion: 1,
		beacon:         true,
		endpoints:      []endpointState{{URL: srv.URL, Transport: "ws"}},
	}
	out, status, err := client.post(context.Background(), "/v1/handshake", []byte("beacon-ws-hs"), nil, "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("beacon ws handshake status=%d err=%v", status, err)
	}
	wantHS := append([]byte{1}, []byte("beacon-ws-hs")...)
	if !bytes.Equal(out, wantHS) {
		t.Fatalf("beacon ws handshake out=%x want=%x", out, wantHS)
	}
	tid := "tid-bws"
	out, status, err = client.post(context.Background(), "/v1/poll", []byte("beacon-ws-poll"), nil, tid)
	if err != nil || status != http.StatusOK {
		t.Fatalf("beacon ws poll status=%d err=%v", status, err)
	}
	wantPoll := make([]byte, 3+len(tid)+len("beacon-ws-poll"))
	wantPoll[0] = 2
	binary.BigEndian.PutUint16(wantPoll[1:3], uint16(len(tid)))
	copy(wantPoll[3:], tid)
	copy(wantPoll[3+len(tid):], "beacon-ws-poll")
	if !bytes.Equal(out, wantPoll) {
		t.Fatalf("beacon ws poll out=%x want=%x", out, wantPoll)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !bytes.Equal(got[0], wantHS) || !bytes.Equal(got[1], wantPoll) {
		t.Fatalf("beacon ws server frames = %x", got)
	}
}

func TestNewImplantClientLoadsBeaconConfig(t *testing.T) {
	serverStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	clientStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	profile := testBeaconProfile(t, []string{http.MethodPost}, shaping.TokenInHeader)
	key := bytes.Repeat([]byte{0x55}, 32)
	cfg := provision.ImplantConfig{
		ListenerID: "listener-b", ServerURL: "http://127.0.0.1:18080",
		ImplantUUID: "imp-b", KeyID: "key-b",
		PrivateKey:      base64.StdEncoding.EncodeToString(clientStatic.Private),
		ServerPublicKey: base64.StdEncoding.EncodeToString(serverStatic.Public),
		Beacon: &provision.BeaconShapingConfig{
			GateKey: base64.StdEncoding.EncodeToString(key), Version: 3, Spec: profile,
		},
	}
	c, err := newImplantClient(cfg)
	if err != nil {
		t.Fatalf("newImplantClient: %v", err)
	}
	if !c.beacon || c.profile == nil || c.profileVersion != 3 || !bytes.Equal(c.edgeKey, key) {
		t.Fatalf("beacon client state = beacon:%v profile:%v version:%d key:%x", c.beacon, c.profile != nil, c.profileVersion, c.edgeKey)
	}
	if len(c.endpoints) != 1 || c.endpoints[0].Transport != "http" {
		t.Fatalf("endpoints = %+v", c.endpoints)
	}
}
