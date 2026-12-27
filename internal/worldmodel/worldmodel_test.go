package worldmodel

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func newTestService(t *testing.T) (*Service, *store.Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "world.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	return New(st), st, ctx
}

func sampleReport() *pb.CheckinReport {
	return &pb.CheckinReport{
		ImplantUuid: "implant-1", Hostname: "lab-host", OsFamily: "linux",
		OsBuild: "6.12.0-lab", Arch: "amd64", Username: "labuser", Uid: 1000,
		MachineId: "machine-1", AgentVersion: "workhorse/0.1.0",
		SleepSec: 1, JitterPct: 10, IpAddresses: []string{"127.0.0.1", "10.0.0.5"},
		Integrity: "medium",
	}
}

func count(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func TestRegisterCheckinAndNormalize(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-1", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if sid == "" {
		t.Fatal("empty session id")
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes`); n != 5 {
		t.Fatalf("canonical nodes = %d, want 5", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges`); n != 3 {
		t.Fatalf("canonical edges = %d, want 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM sessions`); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM observations`); n != 5 {
		t.Fatalf("observations = %d, want 5", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CONTROLS'`); n != 1 {
		t.Fatalf("CONTROLS edges = %d, want 1", n)
	}

	// Same implant + machine_id in the same VRF reuses the session and nodes.
	sid2, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-2", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-1", Report: sampleReport(), Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	if sid2 != sid {
		t.Fatalf("session changed on reconnect: %s -> %s", sid, sid2)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes`); n != 5 {
		t.Fatalf("canonical nodes after reconnect = %d, want 5", n)
	}

	// A structured result becomes an append-only observation.
	var obsID string
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		var err error
		obsID, err = svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "task-1", CapabilityID: "linux.whoami",
			Payload:     []byte{0x0a, 0x03, 'b', 'o', 'b'},
			PayloadType: "cyberstrike.v1.WhoamiResult", TraceID: "trace-1",
			Now: now.Add(2 * time.Minute),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if obsID == "" {
		t.Fatal("empty observation id")
	}
	if n := count(t, db, `SELECT COUNT(1) FROM observations WHERE obs_id = ?`, obsID); n != 1 {
		t.Fatalf("normalized observation missing")
	}
	if n := count(t, db, `SELECT COUNT(1) FROM outbox WHERE topic = 'world.observation.appended' AND aggregate_id = ?`, obsID); n != 1 {
		t.Fatalf("observation outbox event missing")
	}

	// VRF isolation: the same machine_id in another VRF is a new host.
	other := sampleReport()
	other.ImplantUuid = "implant-2"
	other.IpAddresses = []string{"10.0.0.5"}
	if _, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-3", ListenerID: "listener-2", VRFID: "vrf-2",
		ImplantUUID: "implant-2", Report: other, Now: now.Add(3 * time.Minute),
	}); err != nil {
		t.Fatalf("vrf-2 register: %v", err)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 2`); n != 2 {
		t.Fatalf("hosts across VRFs = %d, want 2", n)
	}

	// Projection reload matches the canonical tables.
	proj := NewProjection()
	if err := proj.Load(ctx, db); err != nil {
		t.Fatalf("projection load: %v", err)
	}
	nodes, edges := proj.Counts()
	wantNodes := count(t, db, `SELECT COUNT(1) FROM canonical_nodes`)
	wantEdges := count(t, db, `SELECT COUNT(1) FROM canonical_edges`)
	if nodes != wantNodes || edges != wantEdges {
		t.Fatalf("projection counts = (%d,%d), want (%d,%d)", nodes, edges, wantNodes, wantEdges)
	}
}

func TestRegisterCheckinParentTopology(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	parentSID, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-parent", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-parent", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register parent: %v", err)
	}
	childReport := sampleReport()
	childReport.ImplantUuid = "implant-child"
	childReport.MachineId = "machine-child"
	childReport.Hostname = "child-host"
	childSID, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-child", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-child", ParentSessionID: parentSID,
		Report: childReport, Now: now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("register child: %v", err)
	}
	var gotParent string
	if err := st.DB().QueryRow(`SELECT parent_session_id FROM sessions WHERE session_id = ?`, childSID).Scan(&gotParent); err != nil {
		t.Fatalf("query parent: %v", err)
	}
	if gotParent != parentSID {
		t.Fatalf("child parent_session_id = %q, want %q", gotParent, parentSID)
	}
	if n := count(t, st.DB(), `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_P2P_CHILD_OF'`); n != 1 {
		t.Fatalf("P2P_CHILD_OF edges = %d, want 1", n)
	}
	// A closed or unknown parent is ignored rather than creating a dangling edge.
	orphanReport := sampleReport()
	orphanReport.ImplantUuid = "implant-orphan"
	orphanReport.MachineId = "machine-orphan"
	orphanSID, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "trace-orphan", ListenerID: "listener-1", VRFID: "vrf-1",
		ImplantUUID: "implant-orphan", ParentSessionID: "no-such-parent",
		Report: orphanReport, Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("register orphan: %v", err)
	}
	if err := st.DB().QueryRow(`SELECT parent_session_id FROM sessions WHERE session_id = ?`, orphanSID).Scan(&gotParent); err != nil {
		t.Fatalf("query orphan parent: %v", err)
	}
	if gotParent != "" {
		t.Fatalf("orphan parent_session_id = %q, want empty", gotParent)
	}
}
