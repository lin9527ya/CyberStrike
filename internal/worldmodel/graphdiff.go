package worldmodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	maxGraphDiffFacts = 500
	maxGraphDiffEdges = 500
	maxGraphDiffValue = 64 << 10
)

func offlineEntity(factType pb.EntityType, entityID, vrfID, anchorValue string) *pb.Entity {
	e := &pb.Entity{EntityId: entityID, EntityType: factType, VrfId: vrfID}
	switch factType {
	case pb.EntityType_ENTITY_TYPE_HOST:
		e.Body = &pb.Entity_Host{Host: &pb.Host{Hostname: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_ENDPOINT:
		e.Body = &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: vrfID, Ip: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_IDENTITY:
		e.Body = &pb.Entity_Identity{Identity: &pb.Identity{Name: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_SECRET:
		e.Body = &pb.Entity_Secret{Secret: &pb.Secret{SecretId: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_GROUP:
		e.Body = &pb.Entity_Group{Group: &pb.Group{Name: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_PROCESS:
		e.Body = &pb.Entity_Process{Process: &pb.Process{Name: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL:
		e.Body = &pb.Entity_SecurityControl{SecurityControl: &pb.SecurityControl{Product: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_ARTIFACT:
		e.Body = &pb.Entity_Artifact{Artifact: &pb.Artifact{ArtifactId: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_FOOTPRINT:
		e.Body = &pb.Entity_Footprint{Footprint: &pb.Footprint{FootprintId: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET:
		e.Body = &pb.Entity_BusinessAsset{BusinessAsset: &pb.BusinessAsset{AssetId: anchorValue}}
	case pb.EntityType_ENTITY_TYPE_DECEPTION_SIGNAL:
		e.Body = &pb.Entity_DeceptionSignal{DeceptionSignal: &pb.DeceptionSignal{SignalId: anchorValue, Score: 50}}
	}
	return e
}

// ApplyGraphDiffTx atomically folds a validated offline Graph Diff into the
// observation, anchor and canonical graph layers inside the caller's tx.
func (s *Service) ApplyGraphDiffTx(ctx context.Context, tx *sql.Tx, vrfID, artifactID, taskID, traceID string,
	diff *pb.GraphDiff, now time.Time) (entitiesUpserted, edgesUpserted int, err error) {
	if diff == nil {
		return 0, 0, errors.New("worldmodel: nil graph diff")
	}
	if strings.TrimSpace(vrfID) == "" {
		return 0, 0, errors.New("worldmodel: graph diff requires vrf")
	}
	if len(diff.GetFacts()) > maxGraphDiffFacts || len(diff.GetEdges()) > maxGraphDiffEdges {
		return 0, 0, errors.New("worldmodel: graph diff exceeds fact/edge limit")
	}
	if now.IsZero() {
		now = s.now()
	}
	for _, fact := range diff.GetFacts() {
		if fact == nil {
			return 0, 0, errors.New("worldmodel: nil offline fact")
		}
		if fact.GetEntityType() == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
			return 0, 0, errors.New("worldmodel: offline fact missing entity_type")
		}
		if strings.TrimSpace(fact.GetAnchorType()) == "" || strings.TrimSpace(fact.GetAnchorValue()) == "" {
			return 0, 0, errors.New("worldmodel: offline fact missing anchor")
		}
		if len(fact.GetAnchorValue()) > 1024 || strings.TrimSpace(fact.GetClaimKey()) == "" {
			return 0, 0, errors.New("worldmodel: offline fact invalid anchor/claim key")
		}
		claim := []byte(fact.GetClaimValueJson())
		if len(claim) == 0 || len(claim) > maxGraphDiffValue || !json.Valid(claim) {
			return 0, 0, fmt.Errorf("worldmodel: offline fact %s has invalid claim JSON", fact.GetClaimKey())
		}
		entityID, _, err := resolveOrCreate(ctx, tx, vrfID, fact.GetAnchorType(), fact.GetAnchorValue(), now)
		if err != nil {
			return 0, 0, err
		}
		if err := upsertNode(ctx, tx, offlineEntity(fact.GetEntityType(), entityID, vrfID, fact.GetAnchorValue()), traceID, now); err != nil {
			return 0, 0, err
		}
		entitiesUpserted++
		taint := fact.GetTaintLevel()
		if taint == pb.TaintLevel_TAINT_LEVEL_UNSPECIFIED {
			taint = pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT
		}
		verification := fact.GetVerification()
		if verification == pb.Verification_VERIFICATION_UNSPECIFIED {
			verification = pb.Verification_VERIFICATION_INFERRED
		}
		obsID, err := insertObservation(ctx, tx, observationInput{
			vrfID: vrfID, entityType: fact.GetEntityType(),
			anchorType: fact.GetAnchorType(), anchorValue: fact.GetAnchorValue(),
			claimKey: fact.GetClaimKey(), claimValue: claim,
			taint: taint, verification: verification,
			source:       pb.SourceKind_SOURCE_KIND_OFFLINE_PARSE,
			sourceTaskID: taskID, artifactID: artifactID, now: now,
		})
		if err != nil {
			return 0, 0, err
		}
		payload, _ := json.Marshal(map[string]any{
			"obs_id": obsID, "artifact_id": artifactID, "entity_id": entityID,
			"entity_type": fact.GetEntityType().String(), "claim_key": fact.GetClaimKey(),
			"parser": fact.GetSourceParser(),
		})
		if _, err := store.AppendOutbox(ctx, tx, "world.observation.appended", "world.observation", obsID, traceID, payload, now.UnixMilli()); err != nil {
			return 0, 0, err
		}
	}
	for _, edge := range diff.GetEdges() {
		if edge == nil {
			return 0, 0, errors.New("worldmodel: nil offline edge")
		}
		if edge.GetEdgeType() == pb.EdgeType_EDGE_TYPE_UNSPECIFIED {
			return 0, 0, errors.New("worldmodel: offline edge missing edge_type")
		}
		if strings.TrimSpace(edge.GetSrcAnchorType()) == "" || strings.TrimSpace(edge.GetSrcAnchorValue()) == "" ||
			strings.TrimSpace(edge.GetDstAnchorType()) == "" || strings.TrimSpace(edge.GetDstAnchorValue()) == "" {
			return 0, 0, errors.New("worldmodel: offline edge missing endpoint anchor")
		}
		srcType := edge.GetSrcEntityType()
		if srcType == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
			srcType = pb.EntityType_ENTITY_TYPE_HOST
		}
		dstType := edge.GetDstEntityType()
		if dstType == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
			dstType = pb.EntityType_ENTITY_TYPE_HOST
		}
		srcID, _, err := resolveOrCreate(ctx, tx, vrfID, edge.GetSrcAnchorType(), edge.GetSrcAnchorValue(), now)
		if err != nil {
			return 0, 0, err
		}
		dstID, _, err := resolveOrCreate(ctx, tx, vrfID, edge.GetDstAnchorType(), edge.GetDstAnchorValue(), now)
		if err != nil {
			return 0, 0, err
		}
		if err := upsertNode(ctx, tx, offlineEntity(srcType, srcID, vrfID, edge.GetSrcAnchorValue()), traceID, now); err != nil {
			return 0, 0, err
		}
		if err := upsertNode(ctx, tx, offlineEntity(dstType, dstID, vrfID, edge.GetDstAnchorValue()), traceID, now); err != nil {
			return 0, 0, err
		}
		if err := upsertEdge(ctx, tx, srcID, dstID, edge.GetEdgeType(), traceID, now); err != nil {
			return 0, 0, err
		}
		edgesUpserted++
	}
	return entitiesUpserted, edgesUpserted, nil
}
