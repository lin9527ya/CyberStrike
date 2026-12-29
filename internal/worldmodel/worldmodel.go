// Package worldmodel implements the M1 subset of the three-layer world
// model: append-only observations, a reversible anchor-to-entity ledger and a
// canonical node/edge projection.
package worldmodel

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

// EntityEvent is the outbox payload for world.entity.upserted.
type EntityEvent struct {
	EntityID   string `json:"entity_id"`
	EntityType string `json:"entity_type"`
	VRFID      string `json:"vrf_id"`
	VersionSeq uint64 `json:"version_seq"`
}

// EdgeEvent is the outbox payload for world.edge.upserted.
type EdgeEvent struct {
	EdgeID      string `json:"edge_id"`
	SrcEntityID string `json:"src_entity_id"`
	DstEntityID string `json:"dst_entity_id"`
	EdgeType    string `json:"edge_type"`
	VersionSeq  uint64 `json:"version_seq"`
}

// CheckinInput describes one handshake check-in to register.
type CheckinInput struct {
	TraceID         string
	ListenerID      string
	VRFID           string
	ImplantUUID     string
	ParentSessionID string
	Report          *pb.CheckinReport
	Now             time.Time
	// Rekey marks a handshake that ratchets the transport key epoch of an
	// existing session: the session is resumed, not announced as newly online.
	Rekey bool
}

// ResultNormalization is a structured task result to fold into the graph.
type ResultNormalization struct {
	SessionID    string
	HostEntityID string
	TaskID       string
	CapabilityID string
	Payload      []byte
	PayloadType  string
	TaintOutput  bool
	TraceID      string
	Now          time.Time
}

// Service owns all world-model writes.
type Service struct {
	store *store.Store
	now   func() time.Time
}

func New(s *store.Store) *Service {
	return &Service{store: s, now: func() time.Time { return time.Now().UTC() }}
}

// RegisterCheckin creates/updates the host, identity, endpoints and session
// entities for one implant check-in, in a single transaction.
func (s *Service) RegisterCheckin(ctx context.Context, in CheckinInput) (string, error) {
	if in.Report == nil {
		return "", errors.New("worldmodel: nil check-in report")
	}
	if in.Now.IsZero() {
		in.Now = s.now()
	}
	if in.TraceID == "" {
		in.TraceID = id.New()
	}
	now := in.Now
	nowMS := now.UnixMilli()
	r := in.Report

	var sessionID string
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		// Host: Tier 0 implant binding first; Tier 1 machine_id when present.
		hostAnchorType, hostAnchorValue := "machine_id", strings.TrimSpace(r.GetMachineId())
		if hostAnchorValue == "" {
			hostAnchorType, hostAnchorValue = "implant_uuid", in.ImplantUUID
		}
		hostID, _, err := resolveOrCreate(ctx, tx, in.VRFID, hostAnchorType, hostAnchorValue, now)
		if err != nil {
			return err
		}
		hostEntity := &pb.Entity{
			EntityId: hostID, EntityType: pb.EntityType_ENTITY_TYPE_HOST, VrfId: in.VRFID,
			Body: &pb.Entity_Host{Host: &pb.Host{
				OsFamily: r.GetOsFamily(), OsBuild: r.GetOsBuild(), Arch: r.GetArch(), Hostname: r.GetHostname(),
			}},
		}
		if err := upsertNode(ctx, tx, hostEntity, in.TraceID, now); err != nil {
			return err
		}

		// Session: reuse the active session for this implant so a teamserver
		// restart or reconnect transparently resumes queued tasks.
		var sessionEntityID string
		var priorState string
		err = tx.QueryRowContext(ctx, `
SELECT session_id, entity_id, state FROM sessions
WHERE implant_uuid = ? AND state IN ('ONLINE', 'SUSPENDED_OFFLINE')
ORDER BY created_at DESC LIMIT 1`, in.ImplantUUID).Scan(&sessionID, &sessionEntityID, &priorState)
		if errors.Is(err, sql.ErrNoRows) {
			sessionID = id.New()
			sessionEntityID, _, err = resolveOrCreate(ctx, tx, in.VRFID, "session", sessionID, now)
			if err != nil {
				return err
			}
		} else if err != nil {
			return fmt.Errorf("worldmodel: find session: %w", err)
		}

		parentSessionID := strings.TrimSpace(in.ParentSessionID)
		parentEntityID := ""
		if parentSessionID != "" {
			var parentVRF string
			err := tx.QueryRowContext(ctx, `
SELECT entity_id, vrf_id FROM sessions WHERE session_id = ? AND state != 'CLOSED'`, parentSessionID).
				Scan(&parentEntityID, &parentVRF)
			if errors.Is(err, sql.ErrNoRows) || (err == nil && parentVRF != in.VRFID) {
				parentSessionID, parentEntityID = "", ""
			} else if err != nil {
				return fmt.Errorf("worldmodel: lookup parent session: %w", err)
			}
		}
		metadata, _ := json.Marshal(map[string]any{
			"hostname": r.GetHostname(), "username": r.GetUsername(),
			"os_build": r.GetOsBuild(), "arch": r.GetArch(), "ips": r.GetIpAddresses(),
		})
		if _, err := tx.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, host_entity_id, kind, state,
                      sleep_sec, jitter_pct, last_seen_at, created_at, listener_id, metadata_json, parent_session_id)
VALUES (?, ?, ?, ?, ?, 'IMPLANT', 'ONLINE', ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(session_id) DO UPDATE SET
  vrf_id = excluded.vrf_id, host_entity_id = excluded.host_entity_id,
  state = CASE WHEN sessions.state = 'SUSPENDED_OFFLINE' THEN 'SUSPENDED_OFFLINE' ELSE sessions.state END,
  sleep_sec = excluded.sleep_sec, jitter_pct = excluded.jitter_pct, last_seen_at = excluded.last_seen_at,
  listener_id = excluded.listener_id, metadata_json = excluded.metadata_json,
  parent_session_id = CASE WHEN excluded.parent_session_id != '' THEN excluded.parent_session_id ELSE sessions.parent_session_id END`,
			sessionID, sessionEntityID, in.ImplantUUID, in.VRFID, hostID,
			r.GetSleepSec(), r.GetJitterPct(), nowMS, nowMS, in.ListenerID, string(metadata), parentSessionID); err != nil {
			return fmt.Errorf("worldmodel: upsert session: %w", err)
		}

		sessionEntity := &pb.Entity{
			EntityId: sessionEntityID, EntityType: pb.EntityType_ENTITY_TYPE_SESSION, VrfId: in.VRFID,
			Body: &pb.Entity_Session{Session: &pb.Session{
				SessionId: sessionID, Kind: pb.SessionKind_SESSION_KIND_IMPLANT,
				ImplantProfile: "linux-workhorse", Integrity: r.GetIntegrity(),
				SleepSec: r.GetSleepSec(), JitterPct: r.GetJitterPct(),
				HostEntityId: hostID, State: pb.SessionState_SESSION_STATE_ONLINE,
			}},
		}
		if err := upsertNode(ctx, tx, sessionEntity, in.TraceID, now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, sessionEntityID, hostID, pb.EdgeType_EDGE_TYPE_CONTROLS, in.TraceID, now); err != nil {
			return err
		}
		if parentSessionID != "" && parentEntityID != "" {
			if err := upsertEdge(ctx, tx, sessionEntityID, parentEntityID, pb.EdgeType_EDGE_TYPE_P2P_CHILD_OF, in.TraceID, now); err != nil {
				return err
			}
		}

		if in.Rekey {
			// A rekey handshake keeps the same session: do not emit another
			// session.online event, only audit the key-epoch ratchet.
			if err := store.AppendAudit(ctx, tx, in.TraceID, "IMPLANT", in.ImplantUUID, "session.rekey",
				"session", sessionID, []byte(`{}`), nowMS); err != nil {
				return err
			}
		} else {
			eventPayload, _ := json.Marshal(map[string]any{
				"session_id": sessionID, "implant_uuid": in.ImplantUUID,
				"hostname": r.GetHostname(), "listener_id": in.ListenerID, "vrf_id": in.VRFID,
			})
			if priorState != "SUSPENDED_OFFLINE" {
				if _, err := store.AppendOutbox(ctx, tx, "session.online", "session", sessionID, in.TraceID, eventPayload, nowMS); err != nil {
					return err
				}
			}
			if err := store.AppendAudit(ctx, tx, in.TraceID, "IMPLANT", in.ImplantUUID, "session.checkin",
				"session", sessionID, []byte(`{}`), nowMS); err != nil {
				return err
			}
		}

		for _, claim := range []struct {
			key, value string
			taint      pb.TaintLevel
		}{
			{"hostname", r.GetHostname(), pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT},
			{"os_family", r.GetOsFamily(), pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM},
			{"os_build", r.GetOsBuild(), pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT},
			{"arch", r.GetArch(), pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM},
		} {
			if claim.value == "" {
				continue
			}
			v, _ := json.Marshal(claim.value)
			if _, err := insertObservation(ctx, tx, observationInput{
				vrfID: in.VRFID, entityType: pb.EntityType_ENTITY_TYPE_HOST,
				anchorType: hostAnchorType, anchorValue: hostAnchorValue,
				claimKey: claim.key, claimValue: v, taint: claim.taint,
				verification: pb.Verification_VERIFICATION_VERIFIED, source: pb.SourceKind_SOURCE_KIND_LOCAL_API,
				sourceSessionID: sessionID, now: now,
			}); err != nil {
				return err
			}
		}

		// Identity: local OS user, anchored to the host.
		if r.GetUsername() != "" {
			idAnchor := hostID + ":" + strings.ToLower(strings.TrimSpace(r.GetUsername()))
			identityID, _, err := resolveOrCreate(ctx, tx, in.VRFID, "username", idAnchor, now)
			if err != nil {
				return err
			}
			identity := &pb.Entity{
				EntityId: identityID, EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, VrfId: in.VRFID,
				Body: &pb.Entity_Identity{Identity: &pb.Identity{
					PrincipalType: pb.PrincipalType_PRINCIPAL_TYPE_LOCAL_USER,
					Name:          r.GetUsername(), IsPrivileged: r.GetUid() == 0,
				}},
			}
			if err := upsertNode(ctx, tx, identity, in.TraceID, now); err != nil {
				return err
			}
			v, _ := json.Marshal(r.GetUsername())
			if _, err := insertObservation(ctx, tx, observationInput{
				vrfID: in.VRFID, entityType: pb.EntityType_ENTITY_TYPE_IDENTITY,
				anchorType: "username", anchorValue: idAnchor, claimKey: "username", claimValue: v,
				taint:           pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
				verification:    pb.Verification_VERIFICATION_VERIFIED,
				source:          pb.SourceKind_SOURCE_KIND_LOCAL_API,
				sourceSessionID: sessionID, now: now,
			}); err != nil {
				return err
			}
		}

		// Endpoints: isolate private IP overlaps by VRF.
		for _, ip := range r.GetIpAddresses() {
			if strings.TrimSpace(ip) == "" {
				continue
			}
			endpointID, _, err := resolveOrCreate(ctx, tx, in.VRFID, "endpoint_ip", ip, now)
			if err != nil {
				return err
			}
			endpoint := &pb.Entity{
				EntityId: endpointID, EntityType: pb.EntityType_ENTITY_TYPE_ENDPOINT, VrfId: in.VRFID,
				Body: &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: in.VRFID, Ip: ip}},
			}
			if err := upsertNode(ctx, tx, endpoint, in.TraceID, now); err != nil {
				return err
			}
			if err := upsertEdge(ctx, tx, hostID, endpointID, pb.EdgeType_EDGE_TYPE_EXPOSES, in.TraceID, now); err != nil {
				return err
			}
		}

		return nil
	})
	if err != nil {
		return "", err
	}
	return sessionID, nil
}

// NormalizeResultTx folds one structured task result into the observation
// layer inside the caller's task-state transaction.
func (s *Service) NormalizeResultTx(ctx context.Context, tx *sql.Tx, n ResultNormalization) (string, error) {
	if n.Now.IsZero() {
		n.Now = s.now()
	}
	now := n.Now

	var vrfID, hostEntityID string
	err := tx.QueryRowContext(ctx, `SELECT vrf_id, host_entity_id FROM sessions WHERE session_id = ?`, n.SessionID).Scan(&vrfID, &hostEntityID)
	if err != nil {
		return "", fmt.Errorf("worldmodel: session %s for normalization: %w", n.SessionID, err)
	}
	if hostEntityID == "" {
		hostEntityID = n.HostEntityID
	}
	var anchorType, anchorValue string
	err = tx.QueryRowContext(ctx, `
SELECT anchor_type, anchor_value FROM entity_anchors
WHERE entity_id = ? ORDER BY updated_at LIMIT 1`, hostEntityID).Scan(&anchorType, &anchorValue)
	if errors.Is(err, sql.ErrNoRows) {
		anchorType, anchorValue = "entity_id", hostEntityID
	} else if err != nil {
		return "", fmt.Errorf("worldmodel: host anchor: %w", err)
	}

	wrapped, _ := json.Marshal(struct {
		PayloadType string `json:"payload_type"`
		Payload     []byte `json:"payload"`
	}{PayloadType: n.PayloadType, Payload: n.Payload})
	taint := pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM
	if n.TaintOutput {
		taint = pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT
	}
	obsID, err := insertObservation(ctx, tx, observationInput{
		vrfID: vrfID, entityType: pb.EntityType_ENTITY_TYPE_HOST,
		anchorType: anchorType, anchorValue: anchorValue,
		claimKey: "task.result." + n.CapabilityID, claimValue: wrapped, taint: taint,
		verification: pb.Verification_VERIFICATION_VERIFIED, source: pb.SourceKind_SOURCE_KIND_LOCAL_API,
		sourceTaskID: n.TaskID, sourceSessionID: n.SessionID, now: now,
	})
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]any{
		"obs_id": obsID, "task_id": n.TaskID, "session_id": n.SessionID,
		"entity_id": hostEntityID, "capability_id": n.CapabilityID,
	})
	if _, err := store.AppendOutbox(ctx, tx, "world.observation.appended", "world.observation", obsID, n.TraceID, payload, now.UnixMilli()); err != nil {
		return "", err
	}
	pc := &projectionContext{
		vrfID:           vrfID,
		hostEntityID:    hostEntityID,
		sessionID:       n.SessionID,
		taskID:          n.TaskID,
		traceID:         n.TraceID,
		now:             now,
		taint:           taint,
		verification:    pb.Verification_VERIFICATION_VERIFIED,
		sourceSessionID: n.SessionID,
	}
	var sessionEntityID string
	if err := tx.QueryRowContext(ctx, `SELECT entity_id FROM sessions WHERE session_id = ?`, n.SessionID).Scan(&sessionEntityID); err == nil && sessionEntityID != "" {
		pc.sessionID = sessionEntityID
	}
	if err := pc.projectStructuredResult(ctx, tx, n); err != nil {
		return "", err
	}
	return obsID, nil
}

type observationInput struct {
	vrfID           string
	entityType      pb.EntityType
	anchorType      string
	anchorValue     string
	claimKey        string
	claimValue      []byte
	taint           pb.TaintLevel
	verification    pb.Verification
	source          pb.SourceKind
	sourceTaskID    string
	sourceSessionID string
	artifactID      string
	now             time.Time
}

func insertObservation(ctx context.Context, tx *sql.Tx, in observationInput) (string, error) {
	obsID := id.New()
	_, err := tx.ExecContext(ctx, `
INSERT INTO observations (obs_id, vrf_id, entity_type, anchor_type, anchor_value, claim_key, claim_value,
                          taint_level, verification, source_kind, source_task_id, source_session_id,
                          artifact_id, observed_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		obsID, in.vrfID, int32(in.entityType), in.anchorType, in.anchorValue, in.claimKey, in.claimValue,
		int32(in.taint), int32(in.verification), int32(in.source), in.sourceTaskID, in.sourceSessionID,
		in.artifactID, in.now.UnixMilli())
	if err != nil {
		return "", fmt.Errorf("worldmodel: insert observation: %w", err)
	}
	return obsID, nil
}

// resolveOrCreate maps a (vrf, anchor) to an entity, creating the anchor row
// if it has never been seen. Raw observations are never modified.
func resolveOrCreate(ctx context.Context, tx *sql.Tx, vrfID, anchorType, anchorValue string, now time.Time) (string, bool, error) {
	var entityID string
	var poisoned int
	err := tx.QueryRowContext(ctx, `
SELECT entity_id, is_poisoned FROM entity_anchors
WHERE vrf_id = ? AND anchor_type = ? AND anchor_value = ?`, vrfID, anchorType, anchorValue).Scan(&entityID, &poisoned)
	if err == nil {
		if poisoned != 0 {
			return "", false, fmt.Errorf("worldmodel: anchor %s/%s is poisoned", anchorType, anchorValue)
		}
		return entityID, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", false, fmt.Errorf("worldmodel: resolve anchor: %w", err)
	}
	entityID = id.New()
	if _, err := tx.ExecContext(ctx, `
INSERT INTO entity_anchors (vrf_id, anchor_type, anchor_value, entity_id, updated_at)
VALUES (?, ?, ?, ?, ?)`, vrfID, anchorType, anchorValue, entityID, now.UnixMilli()); err != nil {
		return "", false, fmt.Errorf("worldmodel: create anchor: %w", err)
	}
	return entityID, true, nil
}

func upsertNode(ctx context.Context, tx *sql.Tx, e *pb.Entity, traceID string, now time.Time) error {
	var epoch uint64
	var existingStatus, existingROE, existingProps string
	var existingDirty, existingDeception int
	err := tx.QueryRowContext(ctx, `
SELECT epoch, status, roe_scope, state_dirty, deception_score, props_json FROM canonical_nodes WHERE entity_id = ?`,
		e.GetEntityId()).Scan(&epoch, &existingStatus, &existingROE, &existingDirty, &existingDeception, &existingProps)
	isNew := errors.Is(err, sql.ErrNoRows)
	if isNew {
		epoch = 1
	} else if err != nil {
		return fmt.Errorf("worldmodel: read entity epoch: %w", err)
	}
	version, err := bumpVersion(ctx, tx)
	if err != nil {
		return err
	}
	e.Epoch = epoch
	if e.Meta == nil {
		e.Meta = &pb.MetaEnvelope{}
	}
	if isNew {
		e.Status = pb.EntityStatus_ENTITY_STATUS_ACTIVE
		e.Meta.Verification = pb.Verification_VERIFICATION_VERIFIED
		e.Meta.RoeScope = pb.RoeScope_ROE_SCOPE_IN_SCOPE
		e.Meta.FirstSeenAt = timestamppb.New(now)
	} else {
		// Preserve lifecycle/verification metadata and manual governance flags
		// across re-observations. A superseded/merged entity must not be revived
		// by a later check-in or task result.
		var prevEntity pb.Entity
		if strings.TrimSpace(existingProps) != "" &&
			(protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(existingProps), &prevEntity) == nil {
			if prevEntity.Meta != nil {
				if prevEntity.Meta.FirstSeenAt != nil {
					e.Meta.FirstSeenAt = prevEntity.Meta.FirstSeenAt
				}
				if prevEntity.Meta.Verification != pb.Verification_VERIFICATION_UNSPECIFIED {
					e.Meta.Verification = prevEntity.Meta.Verification
				}
				if prevEntity.Meta.RoeScope != pb.RoeScope_ROE_SCOPE_UNSPECIFIED {
					e.Meta.RoeScope = prevEntity.Meta.RoeScope
				}
				if len(prevEntity.GetSupersededBy()) > 0 && len(e.GetSupersededBy()) == 0 {
					e.SupersededBy = append([]string(nil), prevEntity.GetSupersededBy()...)
				}
			}
		}
		if st, ok := pb.EntityStatus_value[existingStatus]; ok && pb.EntityStatus(st) != pb.EntityStatus_ENTITY_STATUS_UNSPECIFIED {
			e.Status = pb.EntityStatus(st)
		} else {
			e.Status = pb.EntityStatus_ENTITY_STATUS_ACTIVE
		}
		if rs, ok := pb.RoeScope_value[existingROE]; ok && pb.RoeScope(rs) != pb.RoeScope_ROE_SCOPE_UNSPECIFIED {
			e.Meta.RoeScope = pb.RoeScope(rs)
		}
		if e.Meta.Verification == pb.Verification_VERIFICATION_UNSPECIFIED {
			e.Meta.Verification = pb.Verification_VERIFICATION_VERIFIED
		}
		if e.Meta.RoeScope == pb.RoeScope_ROE_SCOPE_UNSPECIFIED {
			e.Meta.RoeScope = pb.RoeScope_ROE_SCOPE_IN_SCOPE
		}
		if e.Meta.FirstSeenAt == nil {
			e.Meta.FirstSeenAt = timestamppb.New(now)
		}
		if existingDirty != 0 {
			e.StateDirty = true
		}
		// Deception score is monotonic unless explicitly reduced via
		// ClearStateDirty; re-observing a host must not erase a canary signal.
		if uint32(existingDeception) > e.GetDeceptionScore() {
			e.DeceptionScore = uint32(existingDeception)
		}
	}
	e.Meta.VersionSeq = version
	e.Meta.LastVerifiedAt = timestamppb.New(now)
	props, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(e)
	if err != nil {
		return fmt.Errorf("worldmodel: marshal entity: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO canonical_nodes (entity_id, entity_type, vrf_id, epoch, status, superseded_by, roe_scope,
                             deception_score, state_dirty, props_json, version_seq, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(entity_id) DO UPDATE SET
  entity_type = excluded.entity_type,
  vrf_id = excluded.vrf_id,
  status = excluded.status,
  superseded_by = excluded.superseded_by,
  props_json = excluded.props_json,
  version_seq = excluded.version_seq,
  updated_at = excluded.updated_at`,
		e.GetEntityId(), int32(e.GetEntityType()), e.GetVrfId(), epoch,
		e.GetStatus().String(), marshalStringList(e.GetSupersededBy()), e.Meta.GetRoeScope().String(),
		e.GetDeceptionScore(), boolToInt(e.GetStateDirty()), string(props), version, now.UnixMilli())
	if err != nil {
		return fmt.Errorf("worldmodel: upsert node: %w", err)
	}
	eventPayload, _ := json.Marshal(EntityEvent{
		EntityID: e.GetEntityId(), EntityType: e.GetEntityType().String(),
		VRFID: e.GetVrfId(), VersionSeq: version,
	})
	if _, err := store.AppendOutbox(ctx, tx, "world.entity.upserted", "world.entity", e.GetEntityId(), traceID, eventPayload, now.UnixMilli()); err != nil {
		return err
	}
	return nil
}

func marshalStringList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// ClearStateDirty resets the manual StateDirty flag on a target entity after
// the operator confirms the environment has been cleaned/verified. It bumps
// the entity epoch and world version so pending approvals must be re-evaluated.
func (s *Service) ClearStateDirty(ctx context.Context, entityID, traceID string, now time.Time) (bool, error) {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return false, errors.New("worldmodel: entity_id required")
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	updated := false
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		var propsJSON string
		err := tx.QueryRowContext(ctx, `SELECT props_json FROM canonical_nodes WHERE entity_id = ?`, entityID).Scan(&propsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		version, err := bumpVersion(ctx, tx)
		if err != nil {
			return err
		}
		var ent pb.Entity
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &ent)
		if ent.Meta == nil {
			ent.Meta = &pb.MetaEnvelope{}
		}
		ent.StateDirty = false
		if ent.GetHost() != nil {
			ent.GetHost().StateDirty = false
		}
		ent.Epoch++
		ent.Meta.VersionSeq = version
		ent.Meta.LastVerifiedAt = timestamppb.New(now)
		raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&ent)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET state_dirty = 0, epoch = epoch + 1, props_json = ?, version_seq = ?, updated_at = ?
WHERE entity_id = ?`, string(raw), version, now.UnixMilli(), entityID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		updated = true
		payload, _ := json.Marshal(map[string]any{"entity_id": entityID, "state_dirty": false, "epoch": ent.GetEpoch()})
		if _, err := store.AppendOutbox(ctx, tx, "world.entity.state_cleared", "world.entity", entityID, traceID, payload, now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", "operator", "world.entity.clean", "world.entity", entityID, payload, now.UnixMilli())
	})
	return updated, err
}

// RecordDeceptionSignal projects a DeceptionSignal observation onto its target
// entity, writing deception_score back to canonical_nodes (monotonic max) and
// updating the target entity's epoch whenever the score increases.
func (s *Service) RecordDeceptionSignal(ctx context.Context, vrfID, targetEntityID, signalID string, score uint32, indicators []string, traceID string, now time.Time) (uint32, error) {
	vrfID = strings.TrimSpace(vrfID)
	targetEntityID = strings.TrimSpace(targetEntityID)
	if vrfID == "" || targetEntityID == "" {
		return 0, errors.New("worldmodel: vrf_id and target_entity_id required")
	}
	if score > 100 {
		score = 100
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	if strings.TrimSpace(signalID) == "" {
		signalID = "signal:" + targetEntityID
	}
	var finalScore uint32
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		sigID, _, err := resolveOrCreate(ctx, tx, vrfID, "deception_signal", signalID, now)
		if err != nil {
			return err
		}
		sig := &pb.Entity{
			EntityId: sigID, EntityType: pb.EntityType_ENTITY_TYPE_DECEPTION_SIGNAL, VrfId: vrfID,
			DeceptionScore: score,
			Body: &pb.Entity_DeceptionSignal{DeceptionSignal: &pb.DeceptionSignal{
				SignalId: sigID, TargetEntityId: targetEntityID, Score: score,
				Indicators: append([]string(nil), indicators...),
			}},
		}
		if err := upsertNode(ctx, tx, sig, traceID, now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, sigID, targetEntityID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, traceID, now); err != nil {
			return err
		}
		var cur int64
		var propsJSON string
		if err := tx.QueryRowContext(ctx, `SELECT deception_score, props_json FROM canonical_nodes WHERE entity_id = ?`, targetEntityID).Scan(&cur, &propsJSON); err != nil {
			return err
		}
		newScore := cur
		if int64(score) > newScore {
			newScore = int64(score)
		}
		finalScore = uint32(newScore)
		if newScore != cur {
			var ent pb.Entity
			_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &ent)
			ent.EntityId = targetEntityID
			ent.DeceptionScore = uint32(newScore)
			if ent.GetHost() != nil {
				// Host body has no deception field; keep hostname/os metadata intact.
			}
			raw, merr := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&ent)
			if merr != nil {
				return merr
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET deception_score = ?, epoch = epoch + 1, props_json = ?, updated_at = ?
WHERE entity_id = ?`, newScore, string(raw), now.UnixMilli(), targetEntityID); err != nil {
				return err
			}
		}
		payload, _ := json.Marshal(map[string]any{
			"signal_id": sigID, "target_entity_id": targetEntityID, "score": finalScore, "indicators": indicators,
		})
		_, err = store.AppendOutbox(ctx, tx, "world.deception.recorded", "world.entity", targetEntityID, traceID, payload, now.UnixMilli())
		return err
	})
	return finalScore, err
}

// ClearStateDirtyEntity is retained as a small alias for callers that prefer
// the convenience naming in tests.
func (s *Service) CleanTargetState(ctx context.Context, entityID string) error {
	_, err := s.ClearStateDirty(ctx, entityID, "", s.now())
	return err
}

// MergeEntities merges sourceID into targetID, marking the source superseded by
// merge, reparenting edges, and bumping target epoch so approvals invalidate.
func (s *Service) MergeEntities(ctx context.Context, sourceID, targetID, traceID string, now time.Time) error {
	sourceID, targetID = strings.TrimSpace(sourceID), strings.TrimSpace(targetID)
	if sourceID == "" || targetID == "" || sourceID == targetID {
		return errors.New("worldmodel: source_id and target_id must be distinct non-empty values")
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	return s.store.Write(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_id = ?`, targetID).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return fmt.Errorf("worldmodel: target entity %q not found", targetID)
		}
		var propsJSON, existingStatus string
		if err := tx.QueryRowContext(ctx, `SELECT status, props_json FROM canonical_nodes WHERE entity_id = ?`, sourceID).Scan(&existingStatus, &propsJSON); err != nil {
			return err
		}
		var src pb.Entity
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &src)
		if src.Meta == nil {
			src.Meta = &pb.MetaEnvelope{}
		}
		src.Status = pb.EntityStatus_ENTITY_STATUS_SUPERSEDED_BY_MERGE
		src.SupersededBy = []string{targetID}
		version, err := bumpVersion(ctx, tx)
		if err != nil {
			return err
		}
		src.Meta.VersionSeq = version
		src.Meta.LastVerifiedAt = timestamppb.New(now)
		raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&src)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET status = ?, superseded_by = ?, props_json = ?, version_seq = ?, updated_at = ?
WHERE entity_id = ?`, src.GetStatus().String(), marshalStringList(src.GetSupersededBy()), string(raw), version, now.UnixMilli(), sourceID); err != nil {
			return err
		}
		// Reparent edges and drop self-loops created by the merge.
		if _, err := tx.ExecContext(ctx, `UPDATE canonical_edges SET src_entity_id = ? WHERE src_entity_id = ?`, targetID, sourceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE canonical_edges SET dst_entity_id = ? WHERE dst_entity_id = ?`, targetID, sourceID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM canonical_edges WHERE src_entity_id = ? AND dst_entity_id = ?`, targetID, targetID); err != nil {
			return err
		}
		// Bump target epoch and clear its state_dirty if the source was marked.
		var srcDirty int
		_ = tx.QueryRowContext(ctx, `SELECT state_dirty FROM canonical_nodes WHERE entity_id = ?`, sourceID).Scan(&srcDirty)
		if srcDirty != 0 {
			_, _ = tx.ExecContext(ctx, `UPDATE canonical_nodes SET state_dirty = 1 WHERE entity_id = ?`, targetID)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE canonical_nodes SET epoch = epoch + 1, updated_at = ? WHERE entity_id = ?`, now.UnixMilli(), targetID); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, sourceID, targetID, pb.EdgeType_EDGE_TYPE_MAY_BE_SAME_AS, traceID, now); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", "operator", "world.entity.merge", "world.entity", sourceID,
			[]byte(`{"target_id":"`+targetID+`"}`), now.UnixMilli())
	})
}

// SplitEntity creates a new canonical entity from a source entity, marking the
// source as superseded by split and bumping both epochs.
func (s *Service) SplitEntity(ctx context.Context, sourceID, newAnchorType, newAnchorValue string, newEntityType pb.EntityType, traceID string, now time.Time) (string, error) {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" || strings.TrimSpace(newAnchorValue) == "" {
		return "", errors.New("worldmodel: source_id and anchor_value required")
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	var newID string
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		var vrfID, propsJSON string
		if err := tx.QueryRowContext(ctx, `SELECT vrf_id, props_json FROM canonical_nodes WHERE entity_id = ?`, sourceID).Scan(&vrfID, &propsJSON); err != nil {
			return err
		}
		if newEntityType == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
			newEntityType = pb.EntityType_ENTITY_TYPE_HOST
		}
		var created bool
		var err error
		newID, created, err = resolveOrCreate(ctx, tx, vrfID, newAnchorType, newAnchorValue, now)
		if err != nil {
			return err
		}
		if !created {
			return fmt.Errorf("worldmodel: split target anchor already maps to %s", newID)
		}
		var src pb.Entity
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &src)
		version, err := bumpVersion(ctx, tx)
		if err != nil {
			return err
		}
		splitEntity := &pb.Entity{
			EntityId: newID, EntityType: newEntityType, VrfId: vrfID, Epoch: 1,
			Status: pb.EntityStatus_ENTITY_STATUS_ACTIVE,
			Body:   &pb.Entity_Host{Host: &pb.Host{Hostname: newAnchorValue}},
		}
		switch newEntityType {
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			splitEntity.Body = &pb.Entity_Identity{Identity: &pb.Identity{Name: newAnchorValue}}
		case pb.EntityType_ENTITY_TYPE_ENDPOINT:
			splitEntity.Body = &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: vrfID, Ip: newAnchorValue}}
		case pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL:
			splitEntity.Body = &pb.Entity_SecurityControl{SecurityControl: &pb.SecurityControl{Product: newAnchorValue}}
		}
		if err := upsertNode(ctx, tx, splitEntity, traceID, now); err != nil {
			return err
		}
		if src.Meta == nil {
			src.Meta = &pb.MetaEnvelope{}
		}
		src.Status = pb.EntityStatus_ENTITY_STATUS_SUPERSEDED_BY_SPLIT
		src.SupersededBy = append(src.SupersededBy, newID)
		src.Epoch++
		src.Meta.VersionSeq = version
		src.Meta.LastVerifiedAt = timestamppb.New(now)
		raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&src)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET status = ?, superseded_by = ?, epoch = ?, props_json = ?, version_seq = ?, updated_at = ?
WHERE entity_id = ?`, src.GetStatus().String(), marshalStringList(src.GetSupersededBy()), src.GetEpoch(), string(raw), version, now.UnixMilli(), sourceID); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, newID, sourceID, pb.EdgeType_EDGE_TYPE_NOT_SAME_AS, traceID, now); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{"source_entity_id": sourceID, "new_entity_id": newID, "anchor_type": newAnchorType, "anchor_value": newAnchorValue})
		if _, err := store.AppendOutbox(ctx, tx, "world.entity_split", "world.entity", sourceID, traceID, payload, now.UnixMilli()); err != nil {
			return err
		}
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", "operator", "world.entity.split", "world.entity", sourceID, payload, now.UnixMilli())
	})
	return newID, err
}

func upsertEdge(ctx context.Context, tx *sql.Tx, src, dst string, typ pb.EdgeType, traceID string, now time.Time) error {
	sum := sha256.Sum256([]byte(src + "|" + dst + "|" + typ.String()))
	edgeID := "edge-" + hex.EncodeToString(sum[:16])
	version, err := bumpVersion(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO canonical_edges (edge_id, src_entity_id, dst_entity_id, edge_type, verification, opsec_cost,
                             props_json, last_verified, expires_at, version_seq)
VALUES (?, ?, ?, ?, ?, 0, '{}', ?, NULL, ?)
ON CONFLICT(edge_id) DO UPDATE SET
  verification = excluded.verification,
  last_verified = excluded.last_verified,
  version_seq = excluded.version_seq`,
		edgeID, src, dst, typ.String(), int32(pb.Verification_VERIFICATION_VERIFIED), now.UnixMilli(), version)
	if err != nil {
		return fmt.Errorf("worldmodel: upsert edge: %w", err)
	}
	eventPayload, _ := json.Marshal(EdgeEvent{
		EdgeID: edgeID, SrcEntityID: src, DstEntityID: dst,
		EdgeType: typ.String(), VersionSeq: version,
	})
	if _, err := store.AppendOutbox(ctx, tx, "world.edge.upserted", "world.edge", edgeID, traceID, eventPayload, now.UnixMilli()); err != nil {
		return err
	}
	return nil
}

func bumpVersion(ctx context.Context, tx *sql.Tx) (uint64, error) {
	var v uint64
	if err := tx.QueryRowContext(ctx, `UPDATE world_meta SET version_seq = version_seq + 1 WHERE id = 1 RETURNING version_seq`).Scan(&v); err != nil {
		return 0, fmt.Errorf("worldmodel: bump version: %w", err)
	}
	return v, nil
}

// TelemetryInput describes one FRAME_TYPE_TELEMETRY payload reported by an
// implant. The payload is untrusted target data and stored as a bounded
// observation only; it never mutates canonical entities directly.
type TelemetryInput struct {
	SessionID string
	TraceID   string
	TaskID    string
	StreamID  uint64
	Payload   []byte
	Now       time.Time
}

// RecordTelemetry appends one bounded target telemetry observation linked to
// the session's host anchor.
func (s *Service) RecordTelemetry(ctx context.Context, in TelemetryInput) (string, error) {
	if strings.TrimSpace(in.SessionID) == "" {
		return "", errors.New("worldmodel: session_id required")
	}
	if len(in.Payload) == 0 {
		return "", nil
	}
	if len(in.Payload) > 16<<10 {
		in.Payload = in.Payload[:16<<10]
	}
	if in.Now.IsZero() {
		in.Now = s.now()
	}
	if in.TraceID == "" {
		in.TraceID = id.New()
	}
	claim, err := json.Marshal(struct {
		StreamID uint64 `json:"stream_id,omitempty"`
		TaskID   string `json:"task_id,omitempty"`
		Payload  []byte `json:"payload"`
	}{StreamID: in.StreamID, TaskID: in.TaskID, Payload: in.Payload})
	if err != nil {
		return "", err
	}
	var obsID string
	err = s.store.Write(ctx, func(tx *sql.Tx) error {
		var vrfID, hostEntityID string
		if err := tx.QueryRowContext(ctx, `SELECT vrf_id, host_entity_id FROM sessions WHERE session_id = ?`, in.SessionID).
			Scan(&vrfID, &hostEntityID); err != nil {
			return fmt.Errorf("worldmodel: telemetry session %s: %w", in.SessionID, err)
		}
		if hostEntityID == "" {
			hostEntityID = in.SessionID
		}
		obs, err := insertObservation(ctx, tx, observationInput{
			vrfID: vrfID, entityType: pb.EntityType_ENTITY_TYPE_HOST,
			anchorType: "entity_id", anchorValue: hostEntityID,
			claimKey: "implant.telemetry", claimValue: claim,
			taint:        pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT,
			verification: pb.Verification_VERIFICATION_INFERRED,
			source:       pb.SourceKind_SOURCE_KIND_LOCAL_API,
			sourceTaskID: in.TaskID, sourceSessionID: in.SessionID, now: in.Now,
		})
		if err != nil {
			return err
		}
		obsID = obs
		payload, _ := json.Marshal(map[string]any{
			"obs_id": obs, "session_id": in.SessionID, "task_id": in.TaskID,
			"entity_id": hostEntityID, "stream_id": in.StreamID,
		})
		if _, err := store.AppendOutbox(ctx, tx, "world.telemetry.recorded", "world.observation", obs, in.TraceID, payload, in.Now.UnixMilli()); err != nil {
			return err
		}
		return nil
	})
	return obsID, err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
