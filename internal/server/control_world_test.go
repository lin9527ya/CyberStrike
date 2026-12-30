package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func TestWorldGovernanceAndPlanningRPCs(t *testing.T) {
	env, ctrl, sid, token, ctx := newM10PlaybookEnv(t)
	env.app.world.SetApprovalInvalidator(task.InvalidatePendingApprovalsForEntityTx)
	db := env.app.store.DB()

	var sessionEntityID, hostA, identityA string
	if err := db.QueryRow(`SELECT entity_id FROM sessions WHERE session_id = ?`, sid).Scan(&sessionEntityID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT host_entity_id FROM sessions WHERE session_id = ?`, sid).Scan(&hostA); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT entity_id FROM canonical_nodes WHERE entity_type = ? AND vrf_id = 'vrf-1'`,
		int32(pb.EntityType_ENTITY_TYPE_IDENTITY)).Scan(&identityA); err != nil {
		t.Fatal(err)
	}
	// Register a second vrf-1 host and a vrf-2 host for merge/scope tests.
	registerImpl := func(trace, vrf, implant, hostname, machine string) string {
		t.Helper()
		if _, err := env.app.world.RegisterCheckin(ctx, worldmodel.CheckinInput{
			TraceID: trace, ListenerID: "listener-m10", VRFID: vrf, ImplantUUID: implant,
			Report: &pb.CheckinReport{
				ImplantUuid: implant, Hostname: hostname, OsFamily: "linux", OsBuild: "6.12",
				Arch: "amd64", Username: "op", Uid: 1000, MachineId: machine,
				SleepSec: 1, JitterPct: 10, IpAddresses: []string{"127.0.0.2"},
			},
			Now: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("register %s: %v", hostname, err)
		}
		var hostID string
		if err := db.QueryRow(`SELECT host_entity_id FROM sessions WHERE implant_uuid = ?`, implant).Scan(&hostID); err != nil {
			t.Fatalf("host id for %s: %v", hostname, err)
		}
		return hostID
	}
	hostB := registerImpl("tr-world-b", "vrf-1", "imp-world-b", "host-b", "machine-b")
	hostOther := registerImpl("tr-world-c", "vrf-2", "imp-world-c", "host-c", "machine-c")

	now := time.Now().UTC().UnixMilli()
	if _, err := db.ExecContext(ctx, `
INSERT INTO canonical_edges (edge_id, src_entity_id, dst_entity_id, edge_type, verification, opsec_cost, props_json, last_verified, expires_at, version_seq)
VALUES ('edge-world-path', ?, ?, 'EDGE_TYPE_VALID_ACCESS', ?, 1, '{}', ?, NULL, 1)`,
		hostA, identityA, int32(pb.Verification_VERIFICATION_VERIFIED), now); err != nil {
		t.Fatalf("insert edge: %v", err)
	}

	// Attack paths: explicit from/to and VRF inference, plus tombstone pruning.
	pathResp, err := ctrl.QueryAttackPaths(ctx, &pb.QueryAttackPathsRequest{
		VrfId: "vrf-1", FromEntityId: sessionEntityID, ToEntityId: identityA, MaxHops: 4, MaxPaths: 5,
	})
	if err != nil {
		t.Fatalf("QueryAttackPaths: %v", err)
	}
	if pathResp.GetVrfId() != "vrf-1" || pathResp.GetAlgorithm() != worldPathAlgorithm || pathResp.GetWorldVersion() == 0 || len(pathResp.GetPaths()) != 1 {
		t.Fatalf("paths response = %+v", pathResp)
	}
	p := pathResp.GetPaths()[0]
	if len(p.GetNodes()) != 3 || p.GetNodes()[0].GetEntityId() != sessionEntityID ||
		p.GetNodes()[1].GetEntityId() != hostA || p.GetNodes()[2].GetEntityId() != identityA {
		t.Fatalf("path nodes = %+v", p.GetNodes())
	}
	if p.GetHops() != 2 || len(p.GetEdgeTypes()) != 2 || p.GetEdgeTypes()[0] != "CONTROLS" || p.GetEdgeTypes()[1] != "VALID_ACCESS" {
		t.Fatalf("path hops/edges = %d/%v", p.GetHops(), p.GetEdgeTypes())
	}
	inferred, err := ctrl.QueryAttackPaths(ctx, &pb.QueryAttackPathsRequest{FromEntityId: sessionEntityID, ToEntityId: identityA})
	if err != nil || inferred.GetVrfId() != "vrf-1" || len(inferred.GetPaths()) != 1 {
		t.Fatalf("inferred-vrf paths = %+v err=%v", inferred, err)
	}
	if _, err := ctrl.QueryAttackPaths(ctx, &pb.QueryAttackPathsRequest{VrfId: "vrf-1", FromEntityId: hostOther, ToEntityId: identityA}); status.Code(err) != codes.NotFound {
		t.Fatalf("cross-vrf path code=%v err=%v, want NotFound", status.Code(err), err)
	}

	frontierResp, err := ctrl.QueryUnexploredFrontier(ctx, &pb.QueryUnexploredFrontierRequest{
		VrfId: "vrf-1", Limit: 10, MaxDeceptionScore: 60,
	})
	if err != nil {
		t.Fatalf("QueryUnexploredFrontier: %v", err)
	}
	if frontierResp.GetVrfId() != "vrf-1" || frontierResp.GetWorldVersion() == 0 || len(frontierResp.GetFrontier()) == 0 {
		t.Fatalf("frontier response = %+v", frontierResp)
	}
	foundHostA := false
	for _, item := range frontierResp.GetFrontier() {
		if item.GetVrfId() != "vrf-1" {
			t.Fatalf("frontier leaked other vrf item: %+v", item)
		}
		if item.GetEntityId() == identityA {
			t.Fatalf("frontier should exclude IDENTITY: %+v", item)
		}
		if item.GetEntityId() == hostA {
			foundHostA = true
		}
	}
	if !foundHostA {
		t.Fatalf("frontier missing hostA: %+v", frontierResp.GetFrontier())
	}

	// Create a human high-noise task that lands in PENDING_APPROVAL against hostA.
	created, err := ctrl.CreateTask(ctx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.cred_collect", ParamsJson: []byte(`{"path":"/etc/shadow"}`),
	})
	if err != nil {
		t.Fatalf("CreateTask pending approval: %v", err)
	}
	taskID := created.GetTask().GetTaskId()
	if created.GetTask().GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("task state = %s, want PENDING_APPROVAL", created.GetTask().GetState())
	}

	// Split hostA: pending approval referencing hostA must invalidate atomically.
	splitResp, err := ctrl.SplitEntity(ctx, &pb.SplitEntityRequest{
		SourceEntityId: hostA, NewAnchorType: "hostname", NewAnchorValue: "lab-m10-split",
		NewEntityType: pb.EntityType_ENTITY_TYPE_HOST, Reason: "misattributed host",
	})
	if err != nil {
		t.Fatalf("SplitEntity: %v", err)
	}
	if splitResp.GetSourceEntityId() != hostA || splitResp.GetNewEntityId() == "" || splitResp.GetSourceEpoch() != 2 || splitResp.GetInvalidatedApprovals() != 1 {
		t.Fatalf("split response = %+v", splitResp)
	}
	var taskState, approvalState, sourceStatus string
	if err := db.QueryRow(`SELECT state FROM tasks WHERE task_id = ?`, taskID).Scan(&taskState); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT state FROM approvals WHERE task_id = ?`, taskID).Scan(&approvalState); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT status FROM canonical_nodes WHERE entity_id = ?`, hostA).Scan(&sourceStatus); err != nil {
		t.Fatal(err)
	}
	if taskState != task.StateInvalidatedStale || approvalState != "INVALIDATED" || sourceStatus != "ENTITY_STATUS_SUPERSEDED_BY_SPLIT" {
		t.Fatalf("post-split state task=%s approval=%s source=%s", taskState, approvalState, sourceStatus)
	}
	// Superseded hostA is excluded from planning and cannot be merged again.
	if after, err := ctrl.QueryAttackPaths(ctx, &pb.QueryAttackPathsRequest{VrfId: "vrf-1", FromEntityId: sessionEntityID, ToEntityId: identityA}); err != nil || len(after.GetPaths()) != 0 {
		t.Fatalf("paths after split = %+v err=%v, want 0", after, err)
	}

	// Second pending approval against hostB; merge the split entity into hostB
	// and verify the target epoch bump invalidates hostB's approval.
	var sidB string
	if err := db.QueryRow(`SELECT session_id FROM sessions WHERE implant_uuid = 'imp-world-b'`).Scan(&sidB); err != nil {
		t.Fatal(err)
	}
	taskB, err := ctrl.CreateTask(ctx, &pb.CreateTaskRequest{
		SessionId: sidB, CapabilityId: "linux.cred_collect", ParamsJson: []byte(`{"path":"/etc/shadow"}`),
	})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	if taskB.GetTask().GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("task B state = %s", taskB.GetTask().GetState())
	}
	mergeResp, err := ctrl.MergeEntities(ctx, &pb.MergeEntitiesRequest{
		SourceEntityId: splitResp.GetNewEntityId(), TargetEntityId: hostB, Reason: "duplicate host",
	})
	if err != nil {
		t.Fatalf("MergeEntities: %v", err)
	}
	if mergeResp.GetSourceEpoch() != 2 || mergeResp.GetTargetEpoch() != 2 || mergeResp.GetInvalidatedApprovals() != 1 {
		t.Fatalf("merge response = %+v", mergeResp)
	}
	var mergedStatus string
	var taskBState string
	_ = db.QueryRow(`SELECT status FROM canonical_nodes WHERE entity_id = ?`, splitResp.GetNewEntityId()).Scan(&mergedStatus)
	_ = db.QueryRow(`SELECT state FROM tasks WHERE task_id = ?`, taskB.GetTask().GetTaskId()).Scan(&taskBState)
	if mergedStatus != "ENTITY_STATUS_SUPERSEDED_BY_MERGE" || taskBState != task.StateInvalidatedStale {
		t.Fatalf("post-merge source=%s taskB=%s", mergedStatus, taskBState)
	}
	// Mismatched/unsupported requests are rejected cleanly.
	if _, err := ctrl.MergeEntities(ctx, &pb.MergeEntitiesRequest{SourceEntityId: hostOther, TargetEntityId: hostB}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("cross-vrf merge code=%v err=%v, want FailedPrecondition", status.Code(err), err)
	}
	if _, err := ctrl.SplitEntity(ctx, &pb.SplitEntityRequest{SourceEntityId: hostOther, NewAnchorType: "hostname", NewAnchorValue: "host-other-split"}); err != nil {
		t.Fatalf("admin split hostOther: %v", err)
	}
	if _, err := ctrl.SplitEntity(ctx, &pb.SplitEntityRequest{SourceEntityId: hostOther, NewAnchorType: "hostname", NewAnchorValue: "host-other-split"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("split superseded code=%v err=%v, want FailedPrecondition", status.Code(err), err)
	}

	// Scoped operator cannot read/plan or mutate another project's entities.
	scopedTok, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{
		Operator: "scoped", Role: roleOperator, Projects: []string{"vrf-1"},
	}, time.Hour)
	scopedCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "Bearer "+scopedTok))
	if _, err := ctrl.QueryAttackPaths(scopedCtx, &pb.QueryAttackPathsRequest{VrfId: "vrf-2"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped path query code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	if _, err := ctrl.QueryUnexploredFrontier(scopedCtx, &pb.QueryUnexploredFrontierRequest{VrfId: "vrf-2"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped frontier query code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	if _, err := ctrl.MergeEntities(scopedCtx, &pb.MergeEntitiesRequest{SourceEntityId: hostOther, TargetEntityId: hostB}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped merge code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	if _, err := ctrl.SplitEntity(scopedCtx, &pb.SplitEntityRequest{SourceEntityId: hostOther, NewAnchorType: "hostname", NewAnchorValue: "nope"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped split code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}

	// Named-account RBAC: auditor reads planning RPCs but cannot mutate entities.
	if !controlAccountMethodAllowed(roleAuditor, "QueryAttackPaths") || !controlAccountMethodAllowed(roleAuditor, "QueryUnexploredFrontier") {
		t.Fatal("auditor should be allowed world planning reads")
	}
	if controlAccountMethodAllowed(roleAuditor, "MergeEntities") || controlAccountMethodAllowed(roleAuditor, "SplitEntity") {
		t.Fatal("auditor must not be allowed world entity mutation")
	}
	if controlRoleAllowed(pki.RoleMCP, controlServicePrefix+"MergeEntities") || controlRoleAllowed(pki.RoleMCP, controlServicePrefix+"SplitEntity") {
		t.Fatal("MCP role must not be allowed world entity mutation")
	}

	// Connect-JSON Web bridge exposes the new planning RPC.
	reqBody := `{"vrfId":"vrf-1","fromEntityId":"` + sessionEntityID + `","toEntityId":"` + identityA + `"}`
	req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/QueryAttackPaths", bytes.NewBufferString(reqBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"algorithm"`) {
		t.Fatalf("web QueryAttackPaths status=%d body=%s", rec.Code, rec.Body.String())
	}
}
