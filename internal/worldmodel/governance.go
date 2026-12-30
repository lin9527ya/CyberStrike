package worldmodel

import (
	"context"
	"database/sql"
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

// Sentinel errors let the control plane map world-model governance failures
// onto stable gRPC status codes without string matching.
var (
	ErrEntityNotFound   = errors.New("worldmodel: entity not found")
	ErrCrossVRF         = errors.New("worldmodel: cross-vrf operation denied")
	ErrEntitySuperseded = errors.New("worldmodel: entity is superseded")
	ErrAnchorExists     = errors.New("worldmodel: split target anchor already resolves to an entity")
)

// ApprovalInvalidator invalidates pending HITL approvals tied to an entity
// inside the caller's transaction so graph mutation and approval invalidation
// commit atomically. The task engine implements this hook; worldmodel only
// depends on the callback signature to avoid an import cycle.
type ApprovalInvalidator func(ctx context.Context, tx *sql.Tx, entityID, actorID, traceID, cause string, now time.Time) (int, error)

type MergeResult struct {
	SourceEntityID       string
	TargetEntityID       string
	SourceEpoch          uint64
	TargetEpoch          uint64
	InvalidatedApprovals int
	WorldVersion         uint64
}

type SplitResult struct {
	SourceEntityID       string
	NewEntityID          string
	SourceEpoch          uint64
	InvalidatedApprovals int
	WorldVersion         uint64
}

// SetApprovalInvalidator wires the task-engine hook used to invalidate pending
// approvals when entities are merged or split. It should be set during
// Teamserver startup before mutations can occur.
func (s *Service) SetApprovalInvalidator(fn ApprovalInvalidator) {
	s.invalidateApproval = fn
}

// MergeEntities merges sourceID into targetID while keeping the legacy
// signature. It records actor "operator" and no free-form reason.
func (s *Service) MergeEntities(ctx context.Context, sourceID, targetID, traceID string, now time.Time) error {
	_, err := s.MergeEntitiesWithActor(ctx, sourceID, targetID, traceID, "operator", "", now)
	return err
}

// MergeEntitiesWithActor marks sourceID as SUPERSEDED_BY_MERGE, reparents its
// edges onto targetID, bumps both epochs (invalidating approvals), emits
// outbox/audit rows, and optionally invalidates pending HITL approvals.
func (s *Service) MergeEntitiesWithActor(ctx context.Context, sourceID, targetID, traceID, actorID, reason string, now time.Time) (MergeResult, error) {
	sourceID, targetID = strings.TrimSpace(sourceID), strings.TrimSpace(targetID)
	if sourceID == "" || targetID == "" || sourceID == targetID {
		return MergeResult{}, errors.New("worldmodel: source_id and target_id must be distinct non-empty values")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 512 {
		return MergeResult{}, errors.New("worldmodel: reason must be <= 512 bytes")
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	actorID = strings.TrimSpace(actorID)
	if actorID == "" {
		actorID = "operator"
	}
	var res MergeResult
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		var tgtVRF, tgtStatus, tgtProps string
		var tgtEpoch uint64
		var tgtType int32
		err := tx.QueryRowContext(ctx, `
SELECT vrf_id, status, epoch, entity_type, props_json FROM canonical_nodes WHERE entity_id = ?`, targetID).
			Scan(&tgtVRF, &tgtStatus, &tgtEpoch, &tgtType, &tgtProps)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrEntityNotFound, targetID)
		}
		if err != nil {
			return err
		}
		var srcVRF, srcStatus, propsJSON string
		var srcEpoch uint64
		var srcType int32
		var srcDirty int
		err = tx.QueryRowContext(ctx, `
SELECT vrf_id, status, epoch, entity_type, state_dirty, props_json FROM canonical_nodes WHERE entity_id = ?`, sourceID).
			Scan(&srcVRF, &srcStatus, &srcEpoch, &srcType, &srcDirty, &propsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrEntityNotFound, sourceID)
		}
		if err != nil {
			return err
		}
		if srcVRF != tgtVRF {
			return fmt.Errorf("%w: source vrf %q target vrf %q", ErrCrossVRF, srcVRF, tgtVRF)
		}
		if IsSupersededStatus(srcStatus) {
			return fmt.Errorf("%w: %s", ErrEntitySuperseded, sourceID)
		}
		_ = tgtStatus // target may be a tombstone; the control plane applies stricter checks.

		var src pb.Entity
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &src)
		if src.Meta == nil {
			src.Meta = &pb.MetaEnvelope{}
		}
		src.Epoch = srcEpoch + 1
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
UPDATE canonical_nodes SET epoch = ?, status = ?, superseded_by = ?, props_json = ?, version_seq = ?, updated_at = ?
WHERE entity_id = ?`, src.GetEpoch(), src.GetStatus().String(), marshalStringList(src.GetSupersededBy()),
			string(raw), version, now.UnixMilli(), sourceID); err != nil {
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
		targetEpoch := tgtEpoch + 1
		if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET epoch = ?, version_seq = ?, updated_at = ?,
  state_dirty = CASE WHEN ? != 0 THEN 1 ELSE state_dirty END
WHERE entity_id = ?`, targetEpoch, version, now.UnixMilli(), srcDirty, targetID); err != nil {
			return err
		}
		// Keep the in-memory projection and outbox consumers in sync for both
		// the tombstoned source and the surviving target.
		for _, ev := range []struct {
			id     string
			entity pb.EntityType
		}{{sourceID, pb.EntityType(srcType)}, {targetID, pb.EntityType(tgtType)}} {
			payload, _ := json.Marshal(EntityEvent{
				EntityID: ev.id, EntityType: ev.entity.String(), VRFID: srcVRF, VersionSeq: version,
			})
			if _, err := store.AppendOutbox(ctx, tx, "world.entity.upserted", "world.entity", ev.id, traceID, payload, now.UnixMilli()); err != nil {
				return err
			}
		}
		if err := upsertEdge(ctx, tx, sourceID, targetID, pb.EdgeType_EDGE_TYPE_MAY_BE_SAME_AS, traceID, now); err != nil {
			return err
		}
		invalidated := 0
		if s.invalidateApproval != nil {
			n, herr := s.invalidateApproval(ctx, tx, sourceID, actorID, traceID, "merge", now)
			if herr != nil {
				return herr
			}
			invalidated += n
			n, herr = s.invalidateApproval(ctx, tx, targetID, actorID, traceID, "merge", now)
			if herr != nil {
				return herr
			}
			invalidated += n
		}
		detail, _ := json.Marshal(map[string]any{
			"source_entity_id": sourceID, "target_entity_id": targetID,
			"source_epoch": srcEpoch + 1, "target_epoch": targetEpoch,
			"reason": reason, "invalidated_approvals": invalidated,
		})
		if _, err := store.AppendOutbox(ctx, tx, "world.entity_merge", "world.entity", sourceID, traceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, "world.entity.merge", "world.entity", sourceID, detail, now.UnixMilli()); err != nil {
			return err
		}
		var worldVersion uint64
		_ = tx.QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&worldVersion)
		res = MergeResult{
			SourceEntityID: sourceID, TargetEntityID: targetID,
			SourceEpoch: srcEpoch + 1, TargetEpoch: targetEpoch,
			InvalidatedApprovals: invalidated, WorldVersion: worldVersion,
		}
		return nil
	})
	return res, err
}

// SplitEntity creates a new canonical entity from sourceID while keeping the
// legacy signature. It records actor "operator" and no free-form reason.
func (s *Service) SplitEntity(ctx context.Context, sourceID, newAnchorType, newAnchorValue string, newEntityType pb.EntityType, traceID string, now time.Time) (string, error) {
	res, err := s.SplitEntityWithActor(ctx, sourceID, newAnchorType, newAnchorValue, newEntityType, traceID, "operator", "", now)
	return res.NewEntityID, err
}

// SplitEntityWithActor creates a new canonical entity anchored at
// (newAnchorType,newAnchorValue), marks sourceID SUPERSEDED_BY_SPLIT, bumps the
// source epoch, emits outbox/audit rows, and optionally invalidates pending
// HITL approvals tied to the source entity.
func (s *Service) SplitEntityWithActor(ctx context.Context, sourceID, newAnchorType, newAnchorValue string, newEntityType pb.EntityType, traceID, actorID, reason string, now time.Time) (SplitResult, error) {
	sourceID = strings.TrimSpace(sourceID)
	newAnchorType = strings.TrimSpace(newAnchorType)
	newAnchorValue = strings.TrimSpace(newAnchorValue)
	if sourceID == "" {
		return SplitResult{}, errors.New("worldmodel: source_id required")
	}
	if newAnchorType == "" || newAnchorValue == "" {
		return SplitResult{}, errors.New("worldmodel: new_anchor_type and new_anchor_value required")
	}
	if len(newAnchorType) > 128 || len(newAnchorValue) > 1024 {
		return SplitResult{}, errors.New("worldmodel: split anchor too long")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 512 {
		return SplitResult{}, errors.New("worldmodel: reason must be <= 512 bytes")
	}
	if _, ok := pb.EntityType_name[int32(newEntityType)]; !ok {
		return SplitResult{}, fmt.Errorf("worldmodel: unknown new_entity_type %d", newEntityType)
	}
	if newEntityType == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
		newEntityType = pb.EntityType_ENTITY_TYPE_HOST
	}
	if now.IsZero() {
		now = s.now()
	}
	if traceID == "" {
		traceID = id.New()
	}
	actorID = strings.TrimSpace(actorID)
	if actorID == "" {
		actorID = "operator"
	}
	var res SplitResult
	err := s.store.Write(ctx, func(tx *sql.Tx) error {
		var vrfID, propsJSON, status string
		var epoch uint64
		if err := tx.QueryRowContext(ctx, `
SELECT vrf_id, props_json, status, epoch FROM canonical_nodes WHERE entity_id = ?`, sourceID).
			Scan(&vrfID, &propsJSON, &status, &epoch); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s", ErrEntityNotFound, sourceID)
			}
			return err
		}
		if IsSupersededStatus(status) {
			return fmt.Errorf("%w: %s", ErrEntitySuperseded, sourceID)
		}
		newID, created, err := resolveOrCreate(ctx, tx, vrfID, newAnchorType, newAnchorValue, now)
		if err != nil {
			return err
		}
		if !created {
			return fmt.Errorf("%w: %s", ErrAnchorExists, newAnchorValue)
		}
		var src pb.Entity
		_ = (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(propsJSON), &src)
		if src.Meta == nil {
			src.Meta = &pb.MetaEnvelope{}
		}
		version, err := bumpVersion(ctx, tx)
		if err != nil {
			return err
		}
		splitEntity := &pb.Entity{
			EntityId: newID, EntityType: newEntityType, VrfId: vrfID, Epoch: 1,
			Status: pb.EntityStatus_ENTITY_STATUS_ACTIVE,
		}
		applySplitEntityBody(splitEntity, newEntityType, vrfID, newAnchorValue)
		if err := upsertNode(ctx, tx, splitEntity, traceID, now); err != nil {
			return err
		}
		src.Epoch = epoch + 1
		src.Status = pb.EntityStatus_ENTITY_STATUS_SUPERSEDED_BY_SPLIT
		src.SupersededBy = append(src.SupersededBy, newID)
		src.Meta.VersionSeq = version
		src.Meta.LastVerifiedAt = timestamppb.New(now)
		raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&src)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE canonical_nodes SET status = ?, superseded_by = ?, epoch = ?, props_json = ?, version_seq = ?, updated_at = ?
WHERE entity_id = ?`, src.GetStatus().String(), marshalStringList(src.GetSupersededBy()), src.GetEpoch(),
			string(raw), version, now.UnixMilli(), sourceID); err != nil {
			return err
		}
		// Keep projection/outbox consumers in sync with the tombstoned source.
		srcPayload, _ := json.Marshal(EntityEvent{
			EntityID: sourceID, EntityType: pb.EntityType(src.GetEntityType()).String(), VRFID: vrfID, VersionSeq: version,
		})
		if _, err := store.AppendOutbox(ctx, tx, "world.entity.upserted", "world.entity", sourceID, traceID, srcPayload, now.UnixMilli()); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, newID, sourceID, pb.EdgeType_EDGE_TYPE_NOT_SAME_AS, traceID, now); err != nil {
			return err
		}
		invalidated := 0
		if s.invalidateApproval != nil {
			n, herr := s.invalidateApproval(ctx, tx, sourceID, actorID, traceID, "split", now)
			if herr != nil {
				return herr
			}
			invalidated += n
		}
		payload, _ := json.Marshal(map[string]any{
			"source_entity_id": sourceID, "new_entity_id": newID,
			"source_epoch": epoch + 1, "anchor_type": newAnchorType, "anchor_value": newAnchorValue,
			"new_entity_type": newEntityType.String(), "reason": reason,
			"invalidated_approvals": invalidated,
		})
		if _, err := store.AppendOutbox(ctx, tx, "world.entity_split", "world.entity", sourceID, traceID, payload, now.UnixMilli()); err != nil {
			return err
		}
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, "world.entity.split", "world.entity", sourceID, payload, now.UnixMilli()); err != nil {
			return err
		}
		var worldVersion uint64
		_ = tx.QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&worldVersion)
		res = SplitResult{
			SourceEntityID: sourceID, NewEntityID: newID, SourceEpoch: epoch + 1,
			InvalidatedApprovals: invalidated, WorldVersion: worldVersion,
		}
		return nil
	})
	return res, err
}

func applySplitEntityBody(e *pb.Entity, t pb.EntityType, vrfID, anchorValue string) {
	switch t {
	case pb.EntityType_ENTITY_TYPE_IDENTITY:
		e.Body = &pb.Entity_Identity{Identity: &pb.Identity{Name: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_ENDPOINT:
		e.Body = &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: vrfID, Ip: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL:
		e.Body = &pb.Entity_SecurityControl{SecurityControl: &pb.SecurityControl{Product: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_SESSION:
		e.Body = &pb.Entity_Session{Session: &pb.Session{SessionId: anchorValue}}
	default:
		e.Body = &pb.Entity_Host{Host: &pb.Host{Hostname: anchorValue}}
	}
}
