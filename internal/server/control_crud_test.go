package server

import (
	"context"
	"database/sql"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func crudAuthContext(t *testing.T, env *webTestEnv) context.Context {
	t.Helper()
	tok, _ := env.app.tokens.Issue("crud-test", time.Hour)
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tok))
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func loopbackReachable(addr string) bool {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

func installTestImplantListeners(t *testing.T, env *webTestEnv) *implantListenerManager {
	t.Helper()
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	mgr := newImplantListenerManager(http.NotFoundHandler(), base, slog.Default())
	env.app.implantListeners = mgr
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	return mgr
}

func mustStatus(t *testing.T, err error, want codes.Code, contains string) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("err=%v, want code %v", err, want)
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		t.Fatalf("err=%v, want message containing %q", err, contains)
	}
}

func TestListenerUpdateDeleteLifecycle(t *testing.T) {
	env := newWebTestEnv(t)
	installTestImplantListeners(t, env)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	addrA, addrB := freeLoopbackAddr(t), freeLoopbackAddr(t)

	created, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "lab-a", Url: "http://" + addrA, VrfId: "vrf-lab", AllowedCidrs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("create listener: %v", err)
	}
	l1 := created.GetListener().GetListenerId()
	if !loopbackReachable(addrA) {
		t.Fatalf("dynamic port %s not bound after create", addrA)
	}
	second, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "lab-b", Url: "http://" + addrA, VrfId: "vrf-lab", AllowedCidrs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("create second listener sharing url: %v", err)
	}
	l2 := second.GetListener().GetListenerId()

	updated, err := cs.UpdateListener(ctx, &pb.UpdateListenerRequest{
		ListenerId: l1, Name: "lab-a2", Url: "http://" + addrB,
		AllowedCidrs: []string{"10.1.0.0/16", "192.168.50.0/24"},
	})
	if err != nil {
		t.Fatalf("update listener: %v", err)
	}
	got := updated.GetListener()
	if got.GetName() != "lab-a2" || got.GetUrl() != "http://"+addrB || got.GetVrfId() != "vrf-lab" ||
		len(got.GetAllowedCidrs()) != 2 || got.GetAllowedCidrs()[0] != "10.1.0.0/16" {
		t.Fatalf("updated listener = %+v", got)
	}
	if !loopbackReachable(addrB) {
		t.Fatalf("new dynamic port %s not bound after update", addrB)
	}
	if !loopbackReachable(addrA) {
		t.Fatalf("old port %s released while listener %s still references it", addrA, l2)
	}

	if _, err := cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l2}); err != nil {
		t.Fatalf("delete second listener: %v", err)
	}
	if loopbackReachable(addrA) {
		t.Fatalf("old shared port %s still bound after last referencing listener was deleted", addrA)
	}

	for _, tc := range []struct {
		name string
		req  *pb.UpdateListenerRequest
		want codes.Code
	}{
		{"empty name", &pb.UpdateListenerRequest{ListenerId: l1, Name: " ", Url: "http://" + addrB, AllowedCidrs: []string{"10.0.0.0/8"}}, codes.InvalidArgument},
		{"bad url", &pb.UpdateListenerRequest{ListenerId: l1, Name: "x", Url: "ftp://example.test", AllowedCidrs: []string{"10.0.0.0/8"}}, codes.InvalidArgument},
		{"empty scope", &pb.UpdateListenerRequest{ListenerId: l1, Name: "x", Url: "http://" + addrB}, codes.InvalidArgument},
		{"bad cidr", &pb.UpdateListenerRequest{ListenerId: l1, Name: "x", Url: "http://" + addrB, AllowedCidrs: []string{"not-a-cidr"}}, codes.InvalidArgument},
		{"missing listener", &pb.UpdateListenerRequest{ListenerId: "missing", Name: "x", Url: "http://" + addrB, AllowedCidrs: []string{"10.0.0.0/8"}}, codes.NotFound},
	} {
		_, err := cs.UpdateListener(ctx, tc.req)
		if status.Code(err) != tc.want {
			t.Fatalf("%s: err=%v, want %v", tc.name, err, tc.want)
		}
	}

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busy := blocker.Addr().String()
	_, err = cs.UpdateListener(ctx, &pb.UpdateListenerRequest{ListenerId: l1, Name: "x", Url: "http://" + busy, AllowedCidrs: []string{"10.0.0.0/8"}})
	_ = blocker.Close()
	mustStatus(t, err, codes.FailedPrecondition, "cannot be bound")
	list, err := cs.ListListeners(ctx, &pb.ListListenersRequest{})
	if err != nil || len(list.GetListeners()) != 1 || list.GetListeners()[0].GetUrl() != "http://"+addrB {
		t.Fatalf("listeners after failed update = %+v err=%v", list.GetListeners(), err)
	}

	addrC := freeLoopbackAddr(t)
	third, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "lab-c", Url: "http://" + addrC, VrfId: "vrf-lab", AllowedCidrs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("create third listener: %v", err)
	}
	l3 := third.GetListener().GetListenerId()
	now := time.Now().UTC().UnixMilli()
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO listener_endpoints (listener_id, uri) VALUES (?, 'https://edge.example.test')`, l3); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO shaping_profiles (profile_id, version, listener_id, spec_json, active, created_at, updated_at)
VALUES ('p-cascade', 1, ?, '{}', 1, ?, ?)`, l3, now, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, profile_json, status, created_at)
VALUES ('imp-l3', 'key-l3', X'00', ?, 'imp', '{}', 'ACTIVE', ?)`, l3, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err = cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l3})
	mustStatus(t, err, codes.FailedPrecondition, "active implant")
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE implants SET status = 'REVOKED' WHERE implant_uuid = 'imp-l3'`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, last_seen_at, created_at, listener_id)
VALUES ('sess-l3', 'ent-l3', 'imp-l3', 'vrf-lab', 'ONLINE', ?, ?, ?)`, now, now, l3)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	_, err = cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l3})
	mustStatus(t, err, codes.FailedPrecondition, "active session")
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET state = 'CLOSED' WHERE session_id = 'sess-l3'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	del, err := cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l3})
	if err != nil || !del.GetDeleted() || del.GetListenerId() != l3 {
		t.Fatalf("delete third listener = %+v err=%v", del, err)
	}
	if loopbackReachable(addrC) {
		t.Fatalf("port %s still bound after delete", addrC)
	}
	for _, table := range []string{"listeners", "listener_endpoints", "shaping_profiles"} {
		var n int
		if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM `+table+` WHERE listener_id = ?`, l3).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s still has %d rows for deleted listener", table, n)
		}
	}
	_, err = cs.DeleteListener(ctx, &pb.DeleteListenerRequest{ListenerId: l3})
	mustStatus(t, err, codes.NotFound, "")
	for _, action := range []string{"listener.create", "listener.update", "listener.delete"} {
		var n int
		if err := env.app.store.DB().QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("audit action %s missing", action)
		}
	}
}

func TestUpdateEdgeNodeAndShapingProfileActiveDelete(t *testing.T) {
	env := newWebTestEnv(t)
	env.app.edgeHub = newEdgeHub(env.app)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)

	_, err := cs.UpdateEdgeNode(ctx, &pb.UpdateEdgeNodeRequest{EdgeId: "missing", Name: "n", Host: "h"})
	mustStatus(t, err, codes.NotFound, "")
	edge, err := cs.CreateEdgeNode(ctx, &pb.CreateEdgeNodeRequest{Name: "edge-1", Host: "edge1.example.test"})
	if err != nil {
		t.Fatalf("create edge node: %v", err)
	}
	edgeID := edge.GetNode().GetEdgeId()
	upd, err := cs.UpdateEdgeNode(ctx, &pb.UpdateEdgeNodeRequest{EdgeId: edgeID, Name: "edge-renamed", Host: "edge2.example.test"})
	if err != nil {
		t.Fatalf("update edge node: %v", err)
	}
	if upd.GetNode().GetName() != "edge-renamed" || upd.GetNode().GetHost() != "edge2.example.test" || upd.GetNode().GetStatus() != "ACTIVE" {
		t.Fatalf("updated edge node = %+v", upd.GetNode())
	}
	_, err = cs.UpdateEdgeNode(ctx, &pb.UpdateEdgeNodeRequest{EdgeId: edgeID, Name: " ", Host: "h"})
	mustStatus(t, err, codes.InvalidArgument, "")
	if _, err := cs.RevokeEdgeNode(ctx, &pb.RevokeEdgeNodeRequest{EdgeId: edgeID}); err != nil {
		t.Fatalf("revoke edge node: %v", err)
	}
	_, err = cs.UpdateEdgeNode(ctx, &pb.UpdateEdgeNodeRequest{EdgeId: edgeID, Name: "n", Host: "h"})
	mustStatus(t, err, codes.FailedPrecondition, "revoked")

	created, err := cs.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "profiles", Url: "https://cdn.example.test", VrfId: "vrf-lab", AllowedCidrs: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("create listener: %v", err)
	}
	listenerID := created.GetListener().GetListenerId()
	spec := `{"hosts":["cdn.example.test"],"paths":["/api/v1/telemetry"]}`
	pub, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: listenerID, ProfileId: "p1", Version: 1, SpecJson: spec, Active: true,
	})
	if err != nil {
		t.Fatalf("publish profile: %v", err)
	}
	if !pub.GetProfile().GetActive() {
		t.Fatal("published profile response active=false, want true")
	}
	listed, err := cs.ListShapingProfiles(ctx, &pb.ListShapingProfilesRequest{ListenerId: listenerID})
	if err != nil || len(listed.GetProfiles()) != 1 || !listed.GetProfiles()[0].GetActive() {
		t.Fatalf("listed profiles = %+v err=%v", listed.GetProfiles(), err)
	}
	disabled, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: listenerID, ProfileId: "p1", Version: 1, SpecJson: listed.GetProfiles()[0].GetSpecJson(), Active: false,
	})
	if err != nil || disabled.GetProfile().GetActive() {
		t.Fatalf("disable profile = %+v err=%v", disabled, err)
	}
	listed, _ = cs.ListShapingProfiles(ctx, &pb.ListShapingProfilesRequest{ListenerId: listenerID})
	if len(listed.GetProfiles()) != 1 || listed.GetProfiles()[0].GetActive() {
		t.Fatalf("listed profiles after disable = %+v", listed.GetProfiles())
	}
	_, err = cs.DeleteShapingProfile(ctx, &pb.DeleteShapingProfileRequest{ProfileId: "p1", Version: 1, ListenerId: "other"})
	mustStatus(t, err, codes.NotFound, "")
	del, err := cs.DeleteShapingProfile(ctx, &pb.DeleteShapingProfileRequest{ProfileId: "p1", Version: 1, ListenerId: listenerID})
	if err != nil || !del.GetDeleted() || del.GetProfileId() != "p1" || del.GetVersion() != 1 {
		t.Fatalf("delete profile = %+v err=%v", del, err)
	}
	listed, _ = cs.ListShapingProfiles(ctx, &pb.ListShapingProfilesRequest{ListenerId: listenerID})
	if len(listed.GetProfiles()) != 0 {
		t.Fatalf("profiles after delete = %+v", listed.GetProfiles())
	}
	_, err = cs.DeleteShapingProfile(ctx, &pb.DeleteShapingProfileRequest{ProfileId: "p1", Version: 1})
	mustStatus(t, err, codes.NotFound, "")
	var audits int
	if err := env.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM audit_ledger WHERE action IN ('edge.update', 'profile.delete')`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits < 2 {
		t.Fatalf("audit rows for edge.update/profile.delete = %d, want >= 2", audits)
	}
}
