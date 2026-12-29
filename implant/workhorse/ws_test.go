package main

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/gateway"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/wire"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

type wsTestKeySource struct{ slot gateway.StaticKeySlot }

func (s wsTestKeySource) HandshakeSlots() []gateway.StaticKeySlot {
	return []gateway.StaticKeySlot{s.slot}
}
func (s wsTestKeySource) ServerKeyAnnouncement() *gateway.ServerKeyAnnouncement { return nil }

func TestImplantWebSocketTransportHandshakeAndPoll(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ws-implant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('lis-ws', 'ws-listener', 'http://127.0.0.1:8080', 'vrf-ws', '["0.0.0.0/0","::/0"]', 'ACTIVE', 1, 1)`); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	serverStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	clientStatic, err := noisechan.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, status, profile_json, created_at)
VALUES ('imp-ws', 'key-ws', ?, 'lis-ws', 'ws-implant', 'ACTIVE', '{}', 1)`, clientStatic.Public); err != nil {
		t.Fatalf("insert implant: %v", err)
	}
	world := worldmodel.New(st)
	eng := task.New(st, world, nil)
	g := gateway.New(st, world, eng,
		wsTestKeySource{slot: gateway.StaticKeySlot{Epoch: 1, Key: serverStatic}},
		pivot.NewManager(nil), nil, nil)
	srv := httptest.NewServer(g)
	defer srv.Close()

	cfg := provision.ImplantConfig{
		ListenerID:      "lis-ws",
		ServerURL:       "ws://" + strings.TrimPrefix(srv.URL, "http://"),
		ImplantUUID:     "imp-ws",
		KeyID:           "key-ws",
		PrivateKey:      base64.StdEncoding.EncodeToString(clientStatic.Private),
		ServerPublicKey: base64.StdEncoding.EncodeToString(serverStatic.Public),
		SleepSec:        1,
		JitterPct:       10,
	}
	client, err := newImplantClient(cfg)
	if err != nil {
		t.Fatalf("newImplantClient: %v", err)
	}
	defer client.resetTransport()
	if ep := client.currentEndpoint(); ep.Transport != "ws" {
		t.Fatalf("endpoint transport = %q, want ws", ep.Transport)
	}
	hsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := client.handshake(hsCtx, 0); err != nil {
		t.Fatalf("ws handshake: %v", err)
	}
	if client.sessionID == "" || client.transportID == "" {
		t.Fatalf("handshake missing ids: session=%q transport=%q", client.sessionID, client.transportID)
	}
	if client.ws == nil {
		t.Fatal("expected persistent ws connection after handshake")
	}
	// Keep polling over the same WebSocket connection.
	resp, err := client.poll(hsCtx, &pb.FrameBundle{Version: wire.BundleVersion})
	if err != nil {
		t.Fatalf("ws poll: %v", err)
	}
	if resp == nil {
		t.Fatal("nil poll response")
	}
	// Second poll works after 1 round-trip.
	resp2, err := client.poll(hsCtx, &pb.FrameBundle{Version: wire.BundleVersion})
	if err != nil {
		t.Fatalf("second ws poll: %v", err)
	}
	if resp2 == nil {
		t.Fatal("nil second poll response")
	}
	// Confirm the session is online in the database.
	var state string
	if err := db.QueryRow(`SELECT state FROM sessions WHERE session_id = ?`, client.sessionID).Scan(&state); err != nil {
		t.Fatalf("query session state: %v", err)
	}
	if state != "ONLINE" {
		t.Fatalf("session state = %q, want ONLINE", state)
	}
}

func TestImplantWebSocketTransportWSS(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "wss-implant.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	if _, err := db.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('lis-wss', 'wss-listener', 'https://127.0.0.1:8443', 'vrf-wss', '["0.0.0.0/0","::/0"]', 'ACTIVE', 1, 1)`); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	serverStatic, _ := noisechan.GenerateStatic()
	clientStatic, _ := noisechan.GenerateStatic()
	if _, err := db.ExecContext(ctx, `
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, status, profile_json, created_at)
VALUES ('imp-wss', 'key-wss', ?, 'lis-wss', 'wss-implant', 'ACTIVE', '{}', 1)`, clientStatic.Public); err != nil {
		t.Fatalf("insert implant: %v", err)
	}
	world := worldmodel.New(st)
	eng := task.New(st, world, nil)
	g := gateway.New(st, world, eng,
		wsTestKeySource{slot: gateway.StaticKeySlot{Epoch: 1, Key: serverStatic}},
		pivot.NewManager(nil), nil, nil)
	srv := httptest.NewTLSServer(g)
	defer srv.Close()

	cfg := provision.ImplantConfig{
		ListenerID:      "lis-wss",
		ServerURL:       "wss://" + strings.TrimPrefix(srv.URL, "https://"),
		ImplantUUID:     "imp-wss",
		KeyID:           "key-wss",
		PrivateKey:      base64.StdEncoding.EncodeToString(clientStatic.Private),
		ServerPublicKey: base64.StdEncoding.EncodeToString(serverStatic.Public),
		SleepSec:        1,
		JitterPct:       10,
	}
	client, err := newImplantClient(cfg)
	if err != nil {
		t.Fatalf("newImplantClient: %v", err)
	}
	defer client.resetTransport()
	hsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := client.handshake(hsCtx, 0); err != nil {
		t.Fatalf("wss handshake: %v", err)
	}
	if resp, err := client.poll(hsCtx, &pb.FrameBundle{Version: wire.BundleVersion}); err != nil || resp == nil {
		t.Fatalf("wss poll: resp=%v err=%v", resp, err)
	}
}
