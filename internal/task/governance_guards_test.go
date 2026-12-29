package task

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func insertSecurityControlNode(t *testing.T, h *harness, hostID, controlID, product string) {
	t.Helper()
	now := time.Now().UTC().UnixMilli()
	err := h.store.Write(h.ctx, func(tx *sql.Tx) error {
		props := `{"entity_id":"` + controlID + `","entity_type":"ENTITY_TYPE_SECURITY_CONTROL","vrf_id":"vrf-1","security_control":{"control_id":"` + controlID + `","vendor":"test","product":"` + product + `","version":"high_detection"}}`
		if _, err := tx.ExecContext(h.ctx, `
INSERT OR REPLACE INTO canonical_nodes (entity_id, entity_type, vrf_id, epoch, status, superseded_by, roe_scope,
  deception_score, state_dirty, props_json, version_seq, updated_at)
VALUES (?, ?, 'vrf-1', 1, 'ACTIVE', '[]', 'IN_SCOPE', 0, 0, ?, 1, ?)`,
			controlID, int32(pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL), props, now); err != nil {
			return err
		}
		edgeID := "edge-" + controlID + "-" + hostID
		if _, err := tx.ExecContext(h.ctx, `
INSERT OR REPLACE INTO canonical_edges (edge_id, src_entity_id, dst_entity_id, edge_type, verification, opsec_cost,
  props_json, last_verified, expires_at, version_seq)
VALUES (?, ?, ?, 'EDGE_TYPE_RUNS_ON', 1, 0, '{}', ?, NULL, 1)`,
			edgeID, controlID, hostID, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert security control: %v", err)
	}
}

func TestEDRMatrixRuleFiresForLinkedSecurityControl(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-edr", "machine-edr", []string{"127.0.0.1"})
	var hostID string
	if err := h.store.DB().QueryRow(`SELECT host_entity_id FROM sessions WHERE session_id = ?`, sid).Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	insertSecurityControlNode(t, h, hostID, "ctrl-edr-1", "crowdstrike_falcon")

	upload := `{"path":"/tmp/edr.bin","data_base64":"aGk="}`
	tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-edr-rule", TraceID: "trace-edr-rule", ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if tk.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY ||
		tk.GetPolicyVerdict().GetMatchedRuleId() != "opsec.edr.matrix_high_detection" {
		t.Fatalf("state=%v verdict=%+v, want REJECTED_POLICY by opsec.edr.matrix_high_detection",
			tk.GetState(), tk.GetPolicyVerdict())
	}
	verdict, err := h.eng.SimulatePolicy(h.ctx, EvalRequest{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload), ActorID: "alice",
	})
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}
	if verdict.GetMatchedRuleId() != "opsec.edr.matrix_high_detection" {
		t.Fatalf("simulate matched rule = %q", verdict.GetMatchedRuleId())
	}
}

func TestApprovalGuardChecksDeceptionAndEDR(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-guard", "machine-guard", []string{"127.0.0.1"})
	var hostID string
	if err := h.store.DB().QueryRow(`SELECT host_entity_id FROM sessions WHERE session_id = ?`, sid).Scan(&hostID); err != nil {
		t.Fatal(err)
	}
	upload := `{"path":"/tmp/guard.bin","data_base64":"aGk="}`

	// Deception score increase invalidates the pending approval guard.
	pending, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-guard-deception", TraceID: "trace-guard-1", ActorID: "alice",
	})
	if err != nil || pending.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("pending state=%v err=%v", pending.GetState(), err)
	}
	if _, err := h.store.DB().Exec(`UPDATE canonical_nodes SET deception_score = 90 WHERE entity_id = ?`, hostID); err != nil {
		t.Fatal(err)
	}
	stale, err := h.eng.DecideApproval(h.ctx, pending.GetTaskId(), true, "alice", "late")
	if err != nil {
		t.Fatalf("decide deception: %v", err)
	}
	if stale.GetState() != pb.TaskState_TASK_STATE_INVALIDATED_STALE || !strings.Contains(stale.GetErrorDetail(), "deception score") {
		t.Fatalf("deception guard state=%v detail=%q", stale.GetState(), stale.GetErrorDetail())
	}
	// Reset deception and verify an EDR fingerprint change also invalidates.
	if _, err := h.store.DB().Exec(`UPDATE canonical_nodes SET deception_score = 0 WHERE entity_id = ?`, hostID); err != nil {
		t.Fatal(err)
	}
	pending2, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-guard-edr", TraceID: "trace-guard-2", ActorID: "alice",
	})
	if err != nil || pending2.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("pending2 state=%v err=%v", pending2.GetState(), err)
	}
	insertSecurityControlNode(t, h, hostID, "ctrl-edr-2", "crowdstrike_falcon")
	stale2, err := h.eng.DecideApproval(h.ctx, pending2.GetTaskId(), true, "alice", "late")
	if err != nil {
		t.Fatalf("decide edr: %v", err)
	}
	if stale2.GetState() != pb.TaskState_TASK_STATE_INVALIDATED_STALE || !strings.Contains(stale2.GetErrorDetail(), "EDR fingerprint") {
		t.Fatalf("edr guard state=%v detail=%q", stale2.GetState(), stale2.GetErrorDetail())
	}
}

func TestApprovalRechecksAndConsumesEnvelope(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-envapp", "machine-envapp", []string{"127.0.0.1"})
	upload := `{"path":"/tmp/envapp.bin","data_base64":"aGk="}`
	now := time.Now().UTC().UnixMilli()
	envID := "env-approval-1"
	// Start with max_noise_tier=2 so the upload goes to HITL while still
	// carrying envelope_id, then relax the envelope to cover it.
	if _, err := h.store.DB().Exec(`
INSERT INTO envelopes (envelope_id, issued_by, vrf_id, capability_ids_json, intent_tags_json,
  max_noise_tier, risk_budget, risk_spent, roe_version, policy_version, status, issued_at, expires_at)
VALUES (?, 'alice', 'vrf-1', '["linux.upload"]', '[]', 2, 30, 0, ?, ?, 'ACTIVE', ?, ?)`,
		envID, h.eng.Policy().RoeVersion(), h.eng.Policy().PolicyVersion(), now, now+3600_000); err != nil {
		t.Fatal(err)
	}
	tk, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-envapp-1", TraceID: "trace-envapp-1", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, EnvelopeID: envID,
	})
	if err != nil || tk.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("initial state=%v err=%v verdict=%+v", tk.GetState(), err, tk.GetPolicyVerdict())
	}
	if _, err := h.store.DB().Exec(`UPDATE envelopes SET max_noise_tier = 3 WHERE envelope_id = ?`, envID); err != nil {
		t.Fatal(err)
	}
	approved, err := h.eng.DecideApproval(h.ctx, tk.GetTaskId(), true, "alice", "approved with envelope")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("approved state=%v detail=%q", approved.GetState(), approved.GetErrorDetail())
	}
	var spent int
	if err := h.store.DB().QueryRow(`SELECT risk_spent FROM envelopes WHERE envelope_id = ?`, envID).Scan(&spent); err != nil {
		t.Fatal(err)
	}
	if spent != 30 {
		t.Fatalf("risk_spent = %d, want 30", spent)
	}

	// Expired envelope at approval time invalidates the pending task.
	env2 := "env-approval-2"
	if _, err := h.store.DB().Exec(`
INSERT INTO envelopes (envelope_id, issued_by, vrf_id, capability_ids_json, intent_tags_json,
  max_noise_tier, risk_budget, risk_spent, roe_version, policy_version, status, issued_at, expires_at)
VALUES (?, 'alice', 'vrf-1', '["linux.upload"]', '[]', 2, 30, 0, ?, ?, 'ACTIVE', ?, ?)`,
		env2, h.eng.Policy().RoeVersion(), h.eng.Policy().PolicyVersion(), now, now+3600_000); err != nil {
		t.Fatal(err)
	}
	tk2, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.upload", ParamsJSON: []byte(upload),
		IdempotencyKey: "idem-envapp-2", TraceID: "trace-envapp-2", ActorID: "ai-1",
		ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT, EnvelopeID: env2,
	})
	if err != nil || tk2.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("second state=%v err=%v", tk2.GetState(), err)
	}
	if _, err := h.store.DB().Exec(`UPDATE envelopes SET max_noise_tier = 3, expires_at = ? WHERE envelope_id = ?`, now-1000, env2); err != nil {
		t.Fatal(err)
	}
	expired, err := h.eng.DecideApproval(h.ctx, tk2.GetTaskId(), true, "alice", "expired")
	if err != nil {
		t.Fatalf("approve expired: %v", err)
	}
	if expired.GetState() != pb.TaskState_TASK_STATE_INVALIDATED_STALE || !strings.Contains(expired.GetErrorDetail(), "expired") {
		t.Fatalf("expired approval state=%v detail=%q", expired.GetState(), expired.GetErrorDetail())
	}
	var approvals int
	if err := h.store.DB().QueryRow(`SELECT COUNT(1) FROM approvals WHERE task_id = ? AND state = ?`,
		tk2.GetTaskId(), approvalInvalidatedStale).Scan(&approvals); err != nil || approvals != 1 {
		t.Fatalf("invalidated approval rows=%d err=%v", approvals, err)
	}
	// Direct consumeEnvelopeTx must also reject expired rows.
	err = h.store.Write(h.ctx, func(tx *sql.Tx) error {
		env, err := loadEnvelopeFrom(h.ctx, tx, env2)
		if err != nil {
			return err
		}
		capDesc := capabilityLookupForTest(t, "linux.upload")
		return consumeEnvelopeTx(h.ctx, tx, env, capDesc, time.Now().UTC())
	})
	if err == nil {
		t.Fatal("consumeEnvelopeTx accepted expired envelope")
	}
}
