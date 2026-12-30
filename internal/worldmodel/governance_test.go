package worldmodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestMergeSplitValidationAuditOutboxAndInvalidator(t *testing.T) {
	svc, st, ctx := newTestService(t)
	t0 := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

	register := func(trace, vrf, implant, machine, hostname string, at time.Time) string {
		t.Helper()
		if _, err := svc.RegisterCheckin(ctx, CheckinInput{
			TraceID: trace, ListenerID: "l-1", VRFID: vrf, ImplantUUID: implant,
			Report: &pb.CheckinReport{
				ImplantUuid: implant, Hostname: hostname, OsFamily: "linux", OsBuild: "6.12",
				Arch: "amd64", Username: "op-" + implant, Uid: 1000, MachineId: machine,
				SleepSec: 1, JitterPct: 10, IpAddresses: []string{"10.0.0.1"},
			},
			Now: at,
		}); err != nil {
			t.Fatalf("register %s: %v", hostname, err)
		}
		var hostID string
		if err := st.DB().QueryRow(`SELECT host_entity_id FROM sessions WHERE implant_uuid = ?`, implant).Scan(&hostID); err != nil {
			t.Fatalf("host id %s: %v", implant, err)
		}
		return hostID
	}
	hostA := register("tr-a", "vrf-1", "imp-a", "m-a", "host-a", t0)
	hostB := register("tr-b", "vrf-1", "imp-b", "m-b", "host-b", t0.Add(time.Second))
	hostC := register("tr-c", "vrf-1", "imp-c", "m-c", "host-c", t0.Add(2*time.Second))
	hostOther := register("tr-other", "vrf-2", "imp-other", "m-other", "host-other", t0.Add(3*time.Second))

	// Cross-VRF merge is rejected before any write.
	if _, err := svc.MergeEntitiesWithActor(ctx, hostOther, hostA, "tr-cross", "alice", "cross", t0.Add(4*time.Second)); !errors.Is(err, ErrCrossVRF) {
		t.Fatalf("cross-vrf merge error = %v, want ErrCrossVRF", err)
	}

	var hookCalls []string
	svc.SetApprovalInvalidator(func(_ context.Context, _ *sql.Tx, entityID, actorID, traceID, cause string, _ time.Time) (int, error) {
		hookCalls = append(hookCalls, cause+":"+entityID+":"+actorID+":"+traceID)
		return 1, nil
	})
	now := t0.Add(5 * time.Second)
	mergeRes, err := svc.MergeEntitiesWithActor(ctx, hostA, hostB, "tr-merge", "alice", "same machine", now)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if mergeRes.SourceEntityID != hostA || mergeRes.TargetEntityID != hostB || mergeRes.SourceEpoch != 2 || mergeRes.TargetEpoch != 2 || mergeRes.InvalidatedApprovals != 2 || mergeRes.WorldVersion == 0 {
		t.Fatalf("merge result = %+v", mergeRes)
	}
	if len(hookCalls) != 2 || hookCalls[0] != "merge:"+hostA+":alice:tr-merge" || hookCalls[1] != "merge:"+hostB+":alice:tr-merge" {
		t.Fatalf("merge invalidator calls = %v", hookCalls)
	}
	var srcStatus, tgtStatus, props string
	var srcEpoch, tgtEpoch uint64
	_ = st.DB().QueryRow(`SELECT status, epoch, props_json FROM canonical_nodes WHERE entity_id = ?`, hostA).Scan(&srcStatus, &srcEpoch, &props)
	_ = st.DB().QueryRow(`SELECT status, epoch FROM canonical_nodes WHERE entity_id = ?`, hostB).Scan(&tgtStatus, &tgtEpoch)
	if srcStatus != "ENTITY_STATUS_SUPERSEDED_BY_MERGE" || srcEpoch != 2 || tgtEpoch != 2 || tgtStatus != "ENTITY_STATUS_ACTIVE" {
		t.Fatalf("merge persisted state: src=%s/%d tgt=%s/%d", srcStatus, srcEpoch, tgtStatus, tgtEpoch)
	}
	// Merging an already superseded source is rejected.
	if _, err := svc.MergeEntitiesWithActor(ctx, hostA, hostC, "tr-merge2", "alice", "", now); !errors.Is(err, ErrEntitySuperseded) {
		t.Fatalf("re-merge error = %v, want ErrEntitySuperseded", err)
	}
	var auditActor, auditDetail string
	var outboxCount int
	if err := st.DB().QueryRow(`SELECT actor_id, detail_json FROM audit_ledger WHERE action = 'world.entity.merge' AND target_id = ?`, hostA).Scan(&auditActor, &auditDetail); err != nil {
		t.Fatalf("merge audit: %v", err)
	}
	if auditActor != "alice" || !json.Valid([]byte(auditDetail)) {
		t.Fatalf("merge audit actor=%q detail=%q", auditActor, auditDetail)
	}
	if err := st.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = 'world.entity_merge' AND aggregate_id = ?`, hostA).Scan(&outboxCount); err != nil || outboxCount != 1 {
		t.Fatalf("world.entity_merge outbox=%d err=%v", outboxCount, err)
	}

	hookCalls = hookCalls[:0]
	splitRes, err := svc.SplitEntityWithActor(ctx, hostC, "hostname", "split-host-c", pb.EntityType_ENTITY_TYPE_HOST, "tr-split", "bob", "wrong attribution", now.Add(time.Second))
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if splitRes.SourceEntityID != hostC || splitRes.NewEntityID == "" || splitRes.SourceEpoch != 2 || splitRes.InvalidatedApprovals != 1 || splitRes.WorldVersion == 0 {
		t.Fatalf("split result = %+v", splitRes)
	}
	if len(hookCalls) != 1 || hookCalls[0] != "split:"+hostC+":bob:tr-split" {
		t.Fatalf("split invalidator calls = %v", hookCalls)
	}
	var newStatus, newProps, splitStatus string
	var newType int32
	_ = st.DB().QueryRow(`SELECT status, props_json FROM canonical_nodes WHERE entity_id = ?`, splitRes.NewEntityID).Scan(&newStatus, &newProps)
	_ = st.DB().QueryRow(`SELECT entity_type FROM canonical_nodes WHERE entity_id = ?`, splitRes.NewEntityID).Scan(&newType)
	_ = st.DB().QueryRow(`SELECT status FROM canonical_nodes WHERE entity_id = ?`, hostC).Scan(&splitStatus)
	if newStatus != "ENTITY_STATUS_ACTIVE" || pb.EntityType(newType) != pb.EntityType_ENTITY_TYPE_HOST || splitStatus != "ENTITY_STATUS_SUPERSEDED_BY_SPLIT" {
		t.Fatalf("split persisted state: new=%s/%d split=%s", newStatus, newType, splitStatus)
	}
	var newEntity pb.Entity
	if err := (protojsonUnmarshal(newProps, &newEntity)); err != nil || newEntity.GetHost().GetHostname() != "split-host-c" {
		t.Fatalf("split new entity props=%s err=%v", newProps, err)
	}
	if err := st.DB().QueryRow(`SELECT actor_id FROM audit_ledger WHERE action = 'world.entity.split' AND target_id = ?`, hostC).Scan(&auditActor); err != nil || auditActor != "bob" {
		t.Fatalf("split audit actor=%q err=%v", auditActor, err)
	}
	var splitOutbox string
	if err := st.DB().QueryRow(`SELECT payload FROM outbox WHERE topic = 'world.entity_split' AND aggregate_id = ?`, hostC).Scan(&splitOutbox); err != nil || !json.Valid([]byte(splitOutbox)) || !contains(splitOutbox, "wrong attribution") {
		t.Fatalf("split outbox payload=%q err=%v", splitOutbox, err)
	}
	// Reusing the same anchor for another split is rejected.
	if _, err := svc.SplitEntityWithActor(ctx, splitRes.NewEntityID, "hostname", "split-host-c", pb.EntityType_ENTITY_TYPE_HOST, "tr-split2", "bob", "", now.Add(2*time.Second)); !errors.Is(err, ErrAnchorExists) {
		t.Fatalf("duplicate anchor split error = %v, want ErrAnchorExists", err)
	}
	// Splitting a superseded entity is rejected.
	if _, err := svc.SplitEntityWithActor(ctx, hostC, "hostname", "split-host-d", pb.EntityType_ENTITY_TYPE_HOST, "tr-split3", "bob", "", now.Add(3*time.Second)); !errors.Is(err, ErrEntitySuperseded) {
		t.Fatalf("split superseded error = %v, want ErrEntitySuperseded", err)
	}
}

func protojsonUnmarshal(raw string, out *pb.Entity) error {
	return protojson.Unmarshal([]byte(raw), out)
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
