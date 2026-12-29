package worldmodel

import (
	"database/sql"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestUpsertNodePreservesLifecycleAndGovernanceMetadata(t *testing.T) {
	svc, st, ctx := newTestService(t)
	t0 := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	if _, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-lc-1", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: t0,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	var hostID string
	if err := st.DB().QueryRow(`SELECT host_entity_id FROM sessions LIMIT 1`).Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	// Mark host state_dirty, deception_score, and custom roe_scope.
	if _, err := st.DB().Exec(`UPDATE canonical_nodes SET state_dirty = 1, deception_score = 55, roe_scope = 'DO_NOT_TOUCH' WHERE entity_id = ?`, hostID); err != nil {
		t.Fatal(err)
	}
	var firstSeenBefore string
	if err := st.DB().QueryRow(`SELECT props_json FROM canonical_nodes WHERE entity_id = ?`, hostID).Scan(&firstSeenBefore); err != nil {
		t.Fatal(err)
	}
	var beforeEnt pb.Entity
	_ = protojson.Unmarshal([]byte(firstSeenBefore), &beforeEnt)
	if beforeEnt.GetMeta().GetFirstSeenAt() == nil {
		t.Fatal("missing initial first_seen_at")
	}

	// Re-check-in later must preserve state_dirty, monotonic deception score,
	// roe_scope and first_seen_at.
	t1 := t0.Add(2 * time.Hour)
	if _, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-lc-2", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: t1,
	}); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	var dirty, deception int
	var roe, props string
	if err := st.DB().QueryRow(`SELECT state_dirty, deception_score, roe_scope, props_json FROM canonical_nodes WHERE entity_id = ?`, hostID).
		Scan(&dirty, &deception, &roe, &props); err != nil {
		t.Fatal(err)
	}
	if dirty != 1 || deception != 55 || roe != "DO_NOT_TOUCH" {
		t.Fatalf("governance metadata overwritten: dirty=%d deception=%d roe=%q", dirty, deception, roe)
	}
	var afterEnt pb.Entity
	if err := protojson.Unmarshal([]byte(props), &afterEnt); err != nil {
		t.Fatal(err)
	}
	if !afterEnt.GetStateDirty() {
		t.Fatal("props.json state_dirty not preserved")
	}
	if !afterEnt.GetMeta().GetFirstSeenAt().AsTime().Equal(beforeEnt.GetMeta().GetFirstSeenAt().AsTime()) {
		t.Fatalf("first_seen_at changed: %v -> %v", beforeEnt.GetMeta().GetFirstSeenAt().AsTime(), afterEnt.GetMeta().GetFirstSeenAt().AsTime())
	}

	// ClearStateDirty resets state_dirty and bumps epoch.
	var epochBefore uint64
	_ = st.DB().QueryRow(`SELECT epoch FROM canonical_nodes WHERE entity_id = ?`, hostID).Scan(&epochBefore)
	ok, err := svc.ClearStateDirty(ctx, hostID, "tr-clean", t1.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("ClearStateDirty = (%v, %v)", ok, err)
	}
	var epochAfter uint64
	if err := st.DB().QueryRow(`SELECT state_dirty, epoch FROM canonical_nodes WHERE entity_id = ?`, hostID).Scan(&dirty, &epochAfter); err != nil {
		t.Fatal(err)
	}
	if dirty != 0 || epochAfter != epochBefore+1 {
		t.Fatalf("after clear: dirty=%d epoch=%d (before=%d)", dirty, epochAfter, epochBefore)
	}
}

func TestRecordDeceptionSignalMergeAndSplit(t *testing.T) {
	svc, st, ctx := newTestService(t)
	t0 := time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC)
	if _, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-dm-1", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: t0,
	}); err != nil {
		t.Fatal(err)
	}
	var hostID, sessionID string
	if err := st.DB().QueryRow(`SELECT host_entity_id, session_id FROM sessions LIMIT 1`).Scan(&hostID, &sessionID); err != nil {
		t.Fatal(err)
	}
	score, err := svc.RecordDeceptionSignal(ctx, "vrf-1", hostID, "canary-dc-1", 72, []string{"honeypot_share"}, "tr-ds-1", t0.Add(time.Minute))
	if err != nil || score != 72 {
		t.Fatalf("RecordDeceptionSignal = (%d, %v)", score, err)
	}
	if n := count(t, st.DB(), `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 13`); n != 1 {
		t.Fatalf("DECEPTION_SIGNAL nodes = %d, want 1", n)
	}
	// Lower score must not erase the monotonic max.
	if score2, err := svc.RecordDeceptionSignal(ctx, "vrf-1", hostID, "canary-dc-1", 10, nil, "tr-ds-2", t0.Add(2*time.Minute)); err != nil || score2 != 72 {
		t.Fatalf("monotonic score = (%d, %v), want 72", score2, err)
	}
	var hostScore int
	_ = st.DB().QueryRow(`SELECT deception_score FROM canonical_nodes WHERE entity_id = ?`, hostID).Scan(&hostScore)
	if hostScore != 72 {
		t.Fatalf("host deception_score = %d, want 72", hostScore)
	}

	// Split the session entity into a new anchor and verify superseded status + epoch bump + event.
	var srcSessionEntityID string
	_ = st.DB().QueryRow(`SELECT entity_id FROM sessions WHERE session_id = ?`, sessionID).Scan(&srcSessionEntityID)
	newID, err := svc.SplitEntity(ctx, srcSessionEntityID, "session", "split-child-1", pb.EntityType_ENTITY_TYPE_SESSION, "tr-split", t0.Add(3*time.Minute))
	if err != nil || newID == "" {
		t.Fatalf("SplitEntity = (%q, %v)", newID, err)
	}
	var srcStatus, superseded string
	_ = st.DB().QueryRow(`SELECT status, superseded_by FROM canonical_nodes WHERE entity_id = ?`, srcSessionEntityID).Scan(&srcStatus, &superseded)
	if srcStatus != "ENTITY_STATUS_SUPERSEDED_BY_SPLIT" || superseded == "[]" {
		t.Fatalf("split source status=%q superseded=%q", srcStatus, superseded)
	}
	if n := count(t, st.DB(), `SELECT COUNT(1) FROM outbox WHERE topic = 'world.entity_split'`); n != 1 {
		t.Fatalf("world.entity_split events = %d, want 1", n)
	}

	// Merge the split entity back into the source; verify superseded_by_merge + edge reparenting.
	if err := svc.MergeEntities(ctx, newID, srcSessionEntityID, "tr-merge", t0.Add(4*time.Minute)); err != nil {
		t.Fatalf("MergeEntities: %v", err)
	}
	_ = st.DB().QueryRow(`SELECT status FROM canonical_nodes WHERE entity_id = ?`, newID).Scan(&srcStatus)
	if srcStatus != "ENTITY_STATUS_SUPERSEDED_BY_MERGE" {
		t.Fatalf("merged source status = %q", srcStatus)
	}
	// Re-observing a superseded node must not revive it to ACTIVE.
	var props string
	_ = st.DB().QueryRow(`SELECT props_json FROM canonical_nodes WHERE entity_id = ?`, newID).Scan(&props)
	revived := &pb.Entity{EntityId: newID, EntityType: pb.EntityType_ENTITY_TYPE_SESSION, VrfId: "vrf-1"}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		return upsertNode(ctx, tx, revived, "tr-revive", t0.Add(5*time.Minute))
	}); err != nil {
		t.Fatalf("upsert superseded: %v", err)
	}
	_ = st.DB().QueryRow(`SELECT status FROM canonical_nodes WHERE entity_id = ?`, newID).Scan(&srcStatus)
	if srcStatus != "ENTITY_STATUS_SUPERSEDED_BY_MERGE" {
		t.Fatalf("superseded entity revived to %q", srcStatus)
	}
}
