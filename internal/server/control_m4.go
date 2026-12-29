package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	"github.com/cyberstrike/cyberstrike/internal/policy"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

func actorFromContext(ctx context.Context, operator string) (actorID string, kind pb.ActorKind, priority uint32) {
	if principal, ok := controlPrincipalFromContext(ctx); ok {
		name := principal.CommonName
		if name == "" {
			name = principal.Role
		}
		if principal.Role == pki.RoleAI || principal.Role == pki.RoleMCP {
			return name, pb.ActorKind_ACTOR_KIND_AI_AGENT, 3
		}
		return name, pb.ActorKind_ACTOR_KIND_HUMAN, 1
	}
	if operator == "" {
		operator = "operator"
	}
	return operator, pb.ActorKind_ACTOR_KIND_HUMAN, 1
}

func capabilityInfoFromBuiltin(b capability.Builtin) *pb.CapabilityInfo {
	return &pb.CapabilityInfo{
		Id: b.ID, Version: b.Version, Summary: b.Summary,
		ParamsSchemaJson: b.ParamsSchemaJSON, NoiseTier: b.NoiseTier,
		Delivery: b.Delivery, ManifestJson: capability.ManifestJSON(b),
	}
}

func (c *ControlServer) SimulatePolicy(ctx context.Context, req *pb.SimulatePolicyRequest) (*pb.SimulatePolicyResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, priority := actorFromContext(ctx, operator)
	if req.GetActorId() != "" {
		actorID = req.GetActorId()
	}
	// AI/MCP certificates cannot self-escalate to a human actor in simulation.
	if principal, ok := controlPrincipalFromContext(ctx); ok &&
		(principal.Role == pki.RoleAI || principal.Role == pki.RoleMCP) &&
		strings.EqualFold(strings.TrimSpace(req.GetActorKind()), "HUMAN") {
		return nil, status.Error(codes.PermissionDenied, "ai/mcp role certificates cannot simulate human actor")
	}
	// A human operator may simulate an AI actor.
	if kind == pb.ActorKind_ACTOR_KIND_HUMAN && req.GetActorKind() != "" {
		switch strings.ToUpper(strings.TrimSpace(req.GetActorKind())) {
		case "AI_AGENT", "AI":
			kind, priority = pb.ActorKind_ACTOR_KIND_AI_AGENT, 3
		case "HUMAN", "":
			kind, priority = pb.ActorKind_ACTOR_KIND_HUMAN, 1
		default:
			return nil, status.Errorf(codes.InvalidArgument, "unsupported actor_kind %q", req.GetActorKind())
		}
	}
	verdict, err := c.app.tasks.SimulatePolicy(ctx, task.EvalRequest{
		SessionID: req.GetSessionId(), CapabilityID: req.GetCapabilityId(),
		ParamsJSON: req.GetParamsJson(), ActorID: actorID, ActorKind: kind,
		ActorPriority: priority, Force: req.GetForce(), EnvelopeID: req.GetEnvelopeId(),
	})
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.SimulatePolicyResponse{Verdict: verdict}, nil
}

func (c *ControlServer) ReloadPolicy(ctx context.Context, req *pb.ReloadPolicyRequest) (*pb.ReloadPolicyResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	bundle := req.GetBundleYaml()
	if strings.TrimSpace(bundle) == "" {
		// Empty bundle reloads from the configured Teamserver policy file, then
		// from the active persisted bundle, and finally from the default bundle.
		switch {
		case strings.TrimSpace(c.app.cfg.PolicyFile) != "":
			raw, readErr := os.ReadFile(c.app.cfg.PolicyFile)
			if readErr != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "read policy file: %v", readErr)
			}
			bundle = string(raw)
		default:
			var stored string
			if qerr := c.app.store.DB().QueryRowContext(ctx, `
SELECT bundle_yaml FROM policy_bundles WHERE active = 1 ORDER BY loaded_at DESC LIMIT 1`).Scan(&stored); qerr == nil && strings.TrimSpace(stored) != "" {
				bundle = stored
			} else {
				bundle = policy.DefaultBundleYAML
			}
		}
		if strings.TrimSpace(bundle) == "" {
			return nil, status.Error(codes.InvalidArgument, "bundle_yaml required")
		}
	}
	eng, err := policy.CompileValidated([]byte(bundle))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := c.now()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE policy_bundles SET active = 0 WHERE active = 1`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
INSERT INTO policy_bundles (policy_version_hash, bundle_yaml, active, loaded_at)
VALUES (?, ?, 1, ?)
ON CONFLICT(policy_version_hash) DO UPDATE SET bundle_yaml = excluded.bundle_yaml, active = 1, loaded_at = excluded.loaded_at`,
			eng.PolicyHash(), bundle, now.UnixMilli())
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.policyHolder.Set(eng)
	c.logger.Info("policy reloaded", "version", eng.PolicyVersion(), "hash", eng.PolicyHash(), "rules", len(eng.RuleInfos()))
	return &pb.ReloadPolicyResponse{
		PolicyVersion: eng.PolicyVersion(), PolicyHash: eng.PolicyHash(),
		RoeVersion: eng.RoeVersion(), RuleCount: uint32(len(eng.RuleInfos())),
	}, nil
}

func (c *ControlServer) ListPolicyRules(ctx context.Context, _ *pb.ListPolicyRulesRequest) (*pb.ListPolicyRulesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	eng := c.app.policyHolder.Engine()
	return &pb.ListPolicyRulesResponse{
		PolicyVersion: eng.PolicyVersion(), PolicyHash: eng.PolicyHash(), RoeVersion: eng.RoeVersion(),
		Rules: eng.RuleInfos(),
	}, nil
}

// ---------------------------------------------------------------------------
// Tactical envelopes
// ---------------------------------------------------------------------------

const envelopeCols = `envelope_id, issued_by, vrf_id, target_entity_ids_json, target_cidrs_json,
 capability_ids_json, intent_tags_json, max_noise_tier, risk_budget, risk_spent,
 roe_version, policy_version, status, reason, issued_at, expires_at`

func scanEnvelope(row interface{ Scan(...any) error }) (*pb.TacticalEnvelope, error) {
	var env pb.TacticalEnvelope
	var targets, cidrs, caps, tags string
	var issued, expires int64
	if err := row.Scan(&env.EnvelopeId, &env.IssuedBy, &env.VrfId, &targets, &cidrs, &caps, &tags,
		&env.MaxNoiseTier, &env.RiskBudget, &env.RiskSpent, &env.RoeVersion, &env.PolicyVersion,
		&env.Status, &env.Reason, &issued, &expires); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(targets), &env.TargetEntityIds)
	_ = json.Unmarshal([]byte(cidrs), &env.TargetCidrs)
	_ = json.Unmarshal([]byte(caps), &env.CapabilityIds)
	_ = json.Unmarshal([]byte(tags), &env.IntentTags)
	env.IssuedAt = timestamppb.New(time.UnixMilli(issued).UTC())
	if expires > 0 {
		env.ExpiresAt = timestamppb.New(time.UnixMilli(expires).UTC())
	}
	return &env, nil
}

func (c *ControlServer) CreateEnvelope(ctx context.Context, req *pb.CreateEnvelopeRequest) (*pb.CreateEnvelopeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	vrf := strings.TrimSpace(req.GetVrfId())
	if vrf == "" {
		return nil, status.Error(codes.InvalidArgument, "vrf_id required")
	}
	if err := c.app.requireActiveProject(ctx, vrf); err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, vrf); err != nil {
		return nil, err
	}
	for _, raw := range req.GetTargetCidrs() {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(raw)); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid target CIDR %q", raw)
		}
	}
	for _, cid := range req.GetCapabilityIds() {
		if _, ok := capability.Lookup(cid); !ok {
			return nil, status.Errorf(codes.InvalidArgument, "unknown capability %q", cid)
		}
	}
	maxNoise := req.GetMaxNoiseTier()
	if maxNoise == 0 {
		maxNoise = 3
	}
	riskBudget := req.GetRiskBudget()
	if riskBudget == 0 {
		riskBudget = 100
	}
	ttl := time.Duration(req.GetTtlSeconds()) * time.Second
	if ttl == 0 {
		ttl = 90 * time.Minute
	}
	if ttl < 0 || ttl > 7*24*time.Hour {
		return nil, status.Error(codes.InvalidArgument, "ttl_seconds must be in (0, 7d]")
	}
	now := c.now()
	eng := c.app.policyHolder.Engine()
	envID := id.New()
	traceID := id.New()
	targetsJSON, _ := json.Marshal(req.GetTargetEntityIds())
	cidrsJSON, _ := json.Marshal(req.GetTargetCidrs())
	capsJSON, _ := json.Marshal(req.GetCapabilityIds())
	tagsJSON, _ := json.Marshal(req.GetIntentTags())
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO envelopes (envelope_id, issued_by, vrf_id, target_entity_ids_json, target_cidrs_json,
  capability_ids_json, intent_tags_json, max_noise_tier, risk_budget, risk_spent,
  roe_version, policy_version, status, reason, issued_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'ACTIVE', ?, ?, ?)`,
			envID, operator, vrf, string(targetsJSON), string(cidrsJSON), string(capsJSON), string(tagsJSON),
			maxNoise, riskBudget, eng.RoeVersion(), eng.PolicyVersion(), req.GetReason(),
			now.UnixMilli(), now.Add(ttl).UnixMilli()); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"envelope_id": envID, "vrf_id": vrf, "risk_budget": riskBudget})
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "envelope.create", "envelope", envID, detail, now.UnixMilli()); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"envelope_id": envID, "vrf_id": vrf, "issued_by": operator})
		_, err := store.AppendOutbox(ctx, tx, "envelope.created", "envelope", envID, traceID, payload, now.UnixMilli())
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	env, err := scanEnvelope(c.app.store.DB().QueryRowContext(ctx, `SELECT `+envelopeCols+` FROM envelopes WHERE envelope_id = ?`, envID))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.CreateEnvelopeResponse{Envelope: env}, nil
}

func (c *ControlServer) ListEnvelopes(ctx context.Context, req *pb.ListEnvelopesRequest) (*pb.ListEnvelopesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `SELECT ` + envelopeCols + ` FROM envelopes WHERE 1 = 1`
	var args []any
	if req.GetVrfId() != "" {
		query += ` AND vrf_id = ?`
		args = append(args, req.GetVrfId())
	}
	if req.GetActiveOnly() {
		query += ` AND status = 'ACTIVE'`
	}
	query += ` ORDER BY issued_at DESC`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	now := c.now()
	resp := &pb.ListEnvelopesResponse{}
	for rows.Next() {
		env, err := scanEnvelope(rows)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if env.GetStatus() == "ACTIVE" && env.GetExpiresAt() != nil && now.After(env.GetExpiresAt().AsTime()) {
			env.Status = "EXPIRED"
		}
		resp.Envelopes = append(resp.Envelopes, env)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filtered := resp.Envelopes[:0]
	for _, env := range resp.Envelopes {
		if c.projectAllowed(ctx, env.GetVrfId()) {
			filtered = append(filtered, env)
		}
	}
	resp.Envelopes = filtered
	return resp, nil
}

func (c *ControlServer) RevokeEnvelope(ctx context.Context, req *pb.RevokeEnvelopeRequest) (*pb.RevokeEnvelopeResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	envID := strings.TrimSpace(req.GetEnvelopeId())
	if envID == "" {
		return nil, status.Error(codes.InvalidArgument, "envelope_id required")
	}
	now := c.now()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE envelopes SET status = 'REVOKED', reason = ? WHERE envelope_id = ? AND status != 'REVOKED'`,
			req.GetReason(), envID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			_ = tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM envelopes WHERE envelope_id = ?`, envID).Scan(&exists)
			if exists == 0 {
				return sql.ErrNoRows
			}
		}
		detail, _ := json.Marshal(map[string]any{"envelope_id": envID, "reason": req.GetReason()})
		return store.AppendAudit(ctx, tx, id.New(), "HUMAN", operator, "envelope.revoke", "envelope", envID, detail, now.UnixMilli())
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "envelope not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	env, err := scanEnvelope(c.app.store.DB().QueryRowContext(ctx, `SELECT `+envelopeCols+` FROM envelopes WHERE envelope_id = ?`, envID))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.RevokeEnvelopeResponse{Envelope: env}, nil
}

// ---------------------------------------------------------------------------
// HITL approvals
// ---------------------------------------------------------------------------

func (c *ControlServer) ListApprovals(ctx context.Context, req *pb.ListApprovalsRequest) (*pb.ListApprovalsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	items, err := c.app.tasks.ListApprovals(ctx, req.GetIncludeDecided())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	vrfs, err := c.sessionVRFMap(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filtered := items[:0]
	for _, a := range items {
		if c.projectAllowed(ctx, vrfs[a.GetSessionId()]) {
			filtered = append(filtered, a)
		}
	}
	return &pb.ListApprovalsResponse{Approvals: filtered}, nil
}

func (c *ControlServer) DecideApproval(ctx context.Context, req *pb.DecideApprovalRequest) (*pb.DecideApprovalResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireTaskAccess(ctx, req.GetTaskId()); err != nil {
		return nil, err
	}
	tk, err := c.app.tasks.DecideApproval(ctx, req.GetTaskId(), req.GetApprove(), operator, req.GetReason())
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.DecideApprovalResponse{Task: tk}, nil
}

// ---------------------------------------------------------------------------
// Leases, fencing, cancellation
// ---------------------------------------------------------------------------

func (c *ControlServer) AcquireLease(ctx context.Context, req *pb.AcquireLeaseRequest) (*pb.AcquireLeaseResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireSessionAccess(ctx, req.GetSessionId()); err != nil {
		return nil, err
	}
	actorID, kind, priority := actorFromContext(ctx, operator)
	ttl := time.Duration(req.GetTtlSeconds()) * time.Second
	if ttl == 0 {
		ttl = 30 * time.Minute
	}
	mode := req.GetLockMode()
	if mode == pb.LeaseMode_LEASE_MODE_UNSPECIFIED || mode == pb.LeaseMode_LEASE_MODE_FREE {
		return nil, status.Error(codes.InvalidArgument, "lock_mode must be SHARED_READ or EXCLUSIVE_MUTATE")
	}
	lease, err := c.app.tasks.AcquireLease(ctx, req.GetSessionId(), mode, ttl, req.GetPhase(), task.LeaseActor{
		ID: actorID, Kind: kind.String(), Priority: priority,
	})
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.AcquireLeaseResponse{Lease: lease}, nil
}

func (c *ControlServer) RenewLease(ctx context.Context, req *pb.RenewLeaseRequest) (*pb.RenewLeaseResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireSessionAccess(ctx, req.GetSessionId()); err != nil {
		return nil, err
	}
	actorID, _, _ := actorFromContext(ctx, operator)
	ttl := time.Duration(req.GetTtlSeconds()) * time.Second
	lease, err := c.app.tasks.RenewLease(ctx, req.GetSessionId(), req.GetFencingToken(), ttl, actorID)
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.RenewLeaseResponse{Lease: lease}, nil
}

func (c *ControlServer) ReleaseLease(ctx context.Context, req *pb.ReleaseLeaseRequest) (*pb.ReleaseLeaseResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireSessionAccess(ctx, req.GetSessionId()); err != nil {
		return nil, err
	}
	actorID, _, _ := actorFromContext(ctx, operator)
	lease, err := c.app.tasks.ReleaseLease(ctx, req.GetSessionId(), req.GetFencingToken(), actorID)
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.ReleaseLeaseResponse{Lease: lease}, nil
}

func (c *ControlServer) ListLeases(ctx context.Context, _ *pb.ListLeasesRequest) (*pb.ListLeasesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	leases, err := c.app.tasks.ListLeases(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	vrfs, err := c.sessionVRFMap(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	filtered := leases[:0]
	for _, l := range leases {
		if c.projectAllowed(ctx, vrfs[l.GetSessionId()]) {
			filtered = append(filtered, l)
		}
	}
	return &pb.ListLeasesResponse{Leases: filtered}, nil
}

func (c *ControlServer) CancelTask(ctx context.Context, req *pb.CancelTaskRequest) (*pb.CancelTaskResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.requireTaskAccess(ctx, req.GetTaskId()); err != nil {
		return nil, err
	}
	tk, err := c.app.tasks.CancelTask(ctx, req.GetTaskId(), req.GetReason(), operator)
	if err != nil {
		return nil, mapTaskError(err)
	}
	return &pb.CancelTaskResponse{Task: tk}, nil
}

// CancelSessionTasks cancels all active tasks in a session and, when cascade
// is set, in every descendant session linked through P2P relay parentage.
func (c *ControlServer) CancelSessionTasks(ctx context.Context, req *pb.CancelSessionTasksRequest) (*pb.CancelSessionTasksResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	root := strings.TrimSpace(req.GetSessionId())
	if root == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id required")
	}
	if err := c.requireSessionAccess(ctx, root); err != nil {
		return nil, err
	}
	var exists int
	if err := c.app.store.DB().QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE session_id = ?`, root).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "session not found")
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	sessionIDs := []string{root}
	if req.GetCascade() {
		rows, err := c.app.store.DB().QueryContext(ctx, `
WITH RECURSIVE subtree(session_id) AS (
  SELECT session_id FROM sessions WHERE session_id = ?
  UNION
  SELECT s.session_id FROM sessions s JOIN subtree st ON s.parent_session_id = st.session_id
  WHERE s.state != 'CLOSED'
)
SELECT session_id FROM subtree`, root)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		var descendants []string
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err != nil {
				rows.Close()
				return nil, status.Error(codes.Internal, err.Error())
			}
			if sid != root {
				descendants = append(descendants, sid)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		rows.Close()
		sort.Strings(descendants)
		sessionIDs = append(sessionIDs, descendants...)
	}
	reason := strings.TrimSpace(req.GetReason())
	if reason == "" {
		reason = "cascade cancel by operator"
	}
	tasks, err := c.app.tasks.CancelSessionTasks(ctx, sessionIDs, reason, operator)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"session_ids": sessionIDs, "cancelled_tasks": len(tasks),
		"cascade": req.GetCascade(), "reason": reason,
	})
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "session.cancel_tasks", "session", root, detail, c.now().UnixMilli())
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.CancelSessionTasksResponse{SessionIds: sessionIDs, Tasks: tasks}, nil
}

// ---------------------------------------------------------------------------
// Capability registry publish / world graph read model
// ---------------------------------------------------------------------------

func (c *ControlServer) PublishCapability(ctx context.Context, req *pb.PublishCapabilityRequest) (*pb.PublishCapabilityResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	raw := []byte(req.GetManifestYaml())
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, status.Error(codes.InvalidArgument, "manifest_yaml required")
	}
	signature := req.GetSignature()
	verified := false
	if len(c.app.capabilityPubKey) > 0 {
		if len(signature) == 0 {
			return nil, status.Error(codes.InvalidArgument, "capability signature required (server capability public key configured)")
		}
		if !capability.VerifyManifestSignature(c.app.capabilityPubKey, raw, signature) {
			return nil, status.Error(codes.PermissionDenied, "capability signature verification failed")
		}
		verified = true
	}
	b, err := capability.RegisterManifestYAML(raw)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])
	now := c.now()
	if signature == nil {
		signature = []byte{}
	}
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO capability_manifests (capability_id, version, manifest_blob, manifest_sha256, signature, created_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(capability_id, version) DO UPDATE SET
  manifest_blob = excluded.manifest_blob, manifest_sha256 = excluded.manifest_sha256,
  signature = excluded.signature, created_at = excluded.created_at`,
			b.ID, b.Version, raw, shaHex, signature, now.UnixMilli()); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"capability_id": b.ID, "version": b.Version, "sha256": shaHex,
			"signed": len(signature) > 0, "signature_verified": verified,
		})
		return store.AppendAudit(ctx, tx, id.New(), "HUMAN", operator, "capability.publish", "capability", b.ID, detail, now.UnixMilli())
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.PublishCapabilityResponse{Capability: capabilityInfoFromBuiltin(b), ManifestSha256: shaHex}, nil
}

func (c *ControlServer) GetWorldGraph(ctx context.Context, req *pb.GetWorldGraphRequest) (*pb.GetWorldGraphResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	query := `SELECT entity_id, entity_type, vrf_id, epoch, status, roe_scope, deception_score,
                     state_dirty, props_json, version_seq FROM canonical_nodes`
	var args []any
	restricted := false
	allProjects, allowedProjects := c.effectiveAccountPrincipal(ctx).projectScope()
	if !allProjects {
		restricted = true
	}
	where := []string{}
	if vrf := strings.TrimSpace(req.GetVrfId()); vrf != "" {
		if !c.projectAllowed(ctx, vrf) {
			return nil, status.Errorf(codes.PermissionDenied, "project %q is outside this account's scope", vrf)
		}
		where = append(where, `vrf_id = ?`)
		args = append(args, vrf)
	} else if restricted {
		if len(allowedProjects) == 0 {
			return &pb.GetWorldGraphResponse{}, nil
		}
		ids := make([]string, 0, len(allowedProjects))
		for id := range allowedProjects {
			ids = append(ids, id)
		}
		placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
		where = append(where, `vrf_id IN (`+placeholders+`)`)
		for _, id := range ids {
			args = append(args, id)
		}
	}
	if len(where) > 0 {
		query += ` WHERE ` + strings.Join(where, ` AND `)
	}
	query += ` ORDER BY updated_at DESC`
	rows, err := c.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	resp := &pb.GetWorldGraphResponse{}
	nodeIDs := map[string]bool{}
	for rows.Next() {
		var n pb.GraphNode
		var entityType int32
		var dirty int
		if err := rows.Scan(&n.EntityId, &entityType, &n.VrfId, &n.Epoch, &n.Status, &n.RoeScope,
			&n.DeceptionScore, &dirty, &n.PropsJson, &n.VersionSeq); err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		n.EntityType = pb.EntityType(entityType).String()
		n.StateDirty = dirty != 0
		nodeIDs[n.EntityId] = true
		resp.Nodes = append(resp.Nodes, &n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows.Close()
	edgeRows, err := c.app.store.DB().QueryContext(ctx, `
SELECT edge_id, src_entity_id, dst_entity_id, edge_type, verification, props_json, version_seq
FROM canonical_edges ORDER BY version_seq DESC`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e pb.GraphEdge
		var verification int32
		if err := edgeRows.Scan(&e.EdgeId, &e.SrcEntityId, &e.DstEntityId, &e.EdgeType,
			&verification, &e.PropsJson, &e.VersionSeq); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if (req.GetVrfId() != "" || restricted) && (!nodeIDs[e.SrcEntityId] || !nodeIDs[e.DstEntityId]) {
			continue
		}
		e.Verification = pb.Verification(verification).String()
		resp.Edges = append(resp.Edges, &e)
	}
	if err := edgeRows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	_ = c.app.store.DB().QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&resp.WorldVersion)
	return resp, nil
}
