package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

func TestPostEdgeWSUsesShapedActionFrames(t *testing.T) {
	key := bytes.Repeat([]byte{0x55}, 32)
	profile := shaping.Profile{
		Hosts:   []string{"edge.example.test"},
		Methods: []string{"GET"},
		Paths:   []string{"/ws/events"},
		Gate: shaping.GateSpec{
			TokenIn: shaping.TokenInQuery, TokenParam: "trace",
			TokenPrefix: "tr-", WindowSec: 120, SkewSlices: 1,
		},
		Upstream: shaping.UpstreamSpec{
			ExtraFields:        map[string]any{"app": "sync"},
			PassthroughHeaders: []string{"X-CS-Transport"},
		},
		Downstream: shaping.DownstreamSpec{ExtraFields: map[string]any{"ok": true}},
		Chaff:      shaping.ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: shaping.AlphabetAlnum},
	}
	if err := profile.Normalize(); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var received [][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws/events" {
			t.Errorf("ws path = %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if r.Host != "edge.example.test" {
			t.Errorf("ws host = %q, want profile host", r.Host)
			http.Error(w, "bad host", http.StatusForbidden)
			return
		}
		token := r.URL.Query().Get("trace")
		if _, ok := shaping.VerifyGateToken(profile, key, "listener-ws", 1, token, time.Now().UTC()); !ok {
			t.Errorf("invalid gate token %q", token)
			http.Error(w, "bad token", http.StatusForbidden)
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
			payload, err := shaping.DecodeRequestPayload(profile, msg)
			if err != nil {
				t.Errorf("decode shaped message: %v", err)
				return
			}
			mu.Lock()
			received = append(received, append([]byte(nil), payload...))
			mu.Unlock()
			_, _, replyBody, err := shaping.EncodeResponse(profile, append([]byte{0}, payload...), time.Now().UTC())
			if err != nil {
				t.Errorf("encode reply: %v", err)
				return
			}
			if err := conn.WriteMessage(websocket.BinaryMessage, replyBody); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	client := &implantClient{
		cfg:            provision.ImplantConfig{ListenerID: "listener-ws"},
		http:           srv.Client(),
		edgeKey:        key,
		profile:        &profile,
		profileVersion: 1,
		endpoints:      []endpointState{{URL: srv.URL, Transport: "ws"}},
	}

	hsBody := []byte("handshake-body")
	out, status, err := client.post(context.Background(), "/v1/handshake", hsBody, nil, "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("edge ws handshake: status=%d err=%v", status, err)
	}
	wantHS := append([]byte{1}, hsBody...)
	if !bytes.Equal(out, wantHS) {
		t.Fatalf("handshake reply = %x, want %x", out, wantHS)
	}

	pollBody := []byte("sealed-envelope-bytes")
	tid := "tid-9"
	out, status, err = client.post(context.Background(), "/v1/poll", pollBody, nil, tid)
	if err != nil || status != http.StatusOK {
		t.Fatalf("edge ws poll: status=%d err=%v", status, err)
	}
	wantPoll := make([]byte, 3+len(tid)+len(pollBody))
	wantPoll[0] = 2
	binary.BigEndian.PutUint16(wantPoll[1:3], uint16(len(tid)))
	copy(wantPoll[3:], tid)
	copy(wantPoll[3+len(tid):], pollBody)
	if !bytes.Equal(out, wantPoll) {
		t.Fatalf("poll reply = %x, want %x", out, wantPoll)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("server received %d frames, want 2", len(received))
	}
	if !bytes.Equal(received[0], wantHS) {
		t.Fatalf("received handshake frame = %x, want %x", received[0], wantHS)
	}
	if !bytes.Equal(received[1], wantPoll) {
		t.Fatalf("received poll frame = %x, want %x", received[1], wantPoll)
	}
}

func TestPostEdgeWSSurfacesGatewayErrorStatus(t *testing.T) {
	key := bytes.Repeat([]byte{0x56}, 32)
	profile := shaping.Profile{
		Hosts:   []string{"edge.example.test"},
		Methods: []string{"GET"},
		Paths:   []string{"/ws/events"},
		Gate: shaping.GateSpec{
			TokenIn: shaping.TokenInHeader, TokenHeader: "X-Trace",
			TokenPrefix: "tr-", WindowSec: 120, SkewSlices: 1,
		},
		Upstream:   shaping.UpstreamSpec{PassthroughHeaders: []string{"X-CS-Transport"}},
		Downstream: shaping.DownstreamSpec{},
		Chaff:      shaping.ChaffSpec{MinBytes: 8, MaxBytes: 24, Alphabet: shaping.AlphabetAlnum},
	}
	if err := profile.Normalize(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Trace") == "" {
			t.Errorf("missing header gate token")
		}
		up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
		// Gateway /v1/ws error prefix: 0x01 + uint16 BE status + message.
		msg := []byte("stale key epoch")
		errFrame := make([]byte, 3+len(msg))
		errFrame[0] = 1
		binary.BigEndian.PutUint16(errFrame[1:3], http.StatusConflict)
		copy(errFrame[3:], msg)
		_, _, replyBody, err := shaping.EncodeResponse(profile, errFrame, time.Now().UTC())
		if err != nil {
			return
		}
		_ = conn.WriteMessage(websocket.BinaryMessage, replyBody)
	}))
	defer srv.Close()

	client := &implantClient{
		cfg:            provision.ImplantConfig{ListenerID: "listener-ws"},
		http:           srv.Client(),
		edgeKey:        key,
		profile:        &profile,
		profileVersion: 1,
		endpoints:      []endpointState{{URL: srv.URL, Transport: "ws"}},
	}
	out, status, err := client.post(context.Background(), "/v1/poll", []byte("poll"), nil, "tid")
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if status != http.StatusConflict || string(out) != "stale key epoch" {
		t.Fatalf("edge ws error = status %d body %q", status, out)
	}
	if client.ws != nil {
		t.Fatal("ws connection should be reset after gateway error")
	}
}
