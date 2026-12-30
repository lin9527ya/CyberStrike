package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

const (
	maxWorldReasonBytes = 512
	worldPathAlgorithm  = "deterministic-weighted-shortest-paths"
)

type worldEntityRow struct {
	entityID   string
	vrfID      string
	entityType pb.EntityType
	status     string
	epoch      uint64
}

func (c *ControlServer) loadWorldEntityRow(ctx context.Context, entityID string) (worldEntityRow, error) {
	var row worldEntityRow
	var entityType int32
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT entity_id, vrf_id, entity_type, status, epoch FROM canonical_nodes WHERE entity_id = ?`, entityID).
		Scan(&row.entityID, &row.vrfID, &entityType, &row.status, &row.epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return row, status.Errorf(codes.NotFound, "entity %q not found", entityID)
	}
	if err != nil {
		return row, status.Error(codes.Internal, err.Error())
	}
	row.entityType = pb.EntityType(entityType)
	return row, nil
}

func worldGovernanceStatus(err error) error {
	switch {
	case errors.Is(err, worldmodel.ErrEntityNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, worldmodel.ErrCrossVRF), errors.Is(err, worldmodel.ErrEntitySuperseded):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, worldmodel.ErrAnchorExists):
		return status.Error(codes.AlreadyExists, err.Error())
	}
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		return err
	}
	return status.Error(codes.Internal, err.Error())
}

// MergeEntities marks source superseded by target after enforcing project
// scope, same-VRF membership, and active-state checks. Pending approvals tied
// to either entity are invalidated atomically by the world-model hook.
func (c *ControlServer) MergeEntities(ctx context.Context, req *pb.MergeEntitiesRequest) (*pb.MergeEntitiesResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if c.app.world == nil {
		return nil, status.Error(codes.FailedPrecondition, "world model unavailable")
	}
	sourceID := strings.TrimSpace(req.GetSourceEntityId())
	targetID := strings.TrimSpace(req.GetTargetEntityId())
	if sourceID == "" || targetID == "" || sourceID == targetID {
		return nil, status.Error(codes.InvalidArgument, "source_entity_id and target_entity_id must be distinct non-empty values")
	}
	reason := strings.TrimSpace(req.GetReason())
	if len(reason) > maxWorldReasonBytes {
		return nil, status.Errorf(codes.InvalidArgument, "reason must be <= %d bytes", maxWorldReasonBytes)
	}
	srcRow, err := c.loadWorldEntityRow(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	tgtRow, err := c.loadWorldEntityRow(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, srcRow.vrfID); err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, tgtRow.vrfID); err != nil {
		return nil, err
	}
	if srcRow.vrfID != tgtRow.vrfID {
		return nil, status.Errorf(codes.FailedPrecondition, "source and target belong to different VRF/projects (%q vs %q)", srcRow.vrfID, tgtRow.vrfID)
	}
	if worldmodel.IsSupersededStatus(srcRow.status) {
		return nil, status.Errorf(codes.FailedPrecondition, "source entity %s is already superseded", sourceID)
	}
	if worldmodel.IsSupersededStatus(tgtRow.status) {
		return nil, status.Errorf(codes.FailedPrecondition, "target entity %s is superseded", targetID)
	}
	actorID, _, _ := actorFromContext(ctx, operator)
	traceID := id.New()
	res, err := c.app.world.MergeEntitiesWithActor(ctx, sourceID, targetID, traceID, actorID, reason, c.now())
	if err != nil {
		return nil, worldGovernanceStatus(err)
	}
	return &pb.MergeEntitiesResponse{
		SourceEntityId: sourceID, TargetEntityId: targetID,
		SourceEpoch: res.SourceEpoch, TargetEpoch: res.TargetEpoch,
		InvalidatedApprovals: uint32(res.InvalidatedApprovals), WorldVersion: res.WorldVersion,
	}, nil
}

// SplitEntity creates a new canonical entity from sourceID using a new anchor
// and marks the source superseded by split. Pending approvals tied to the source
// entity are invalidated atomically.
func (c *ControlServer) SplitEntity(ctx context.Context, req *pb.SplitEntityRequest) (*pb.SplitEntityResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	if c.app.world == nil {
		return nil, status.Error(codes.FailedPrecondition, "world model unavailable")
	}
	sourceID := strings.TrimSpace(req.GetSourceEntityId())
	anchorType := strings.TrimSpace(req.GetNewAnchorType())
	anchorValue := strings.TrimSpace(req.GetNewAnchorValue())
	if sourceID == "" || anchorType == "" || anchorValue == "" {
		return nil, status.Error(codes.InvalidArgument, "source_entity_id, new_anchor_type and new_anchor_value are required")
	}
	if len(anchorType) > 128 || len(anchorValue) > 1024 {
		return nil, status.Error(codes.InvalidArgument, "split anchor type/value too long")
	}
	reason := strings.TrimSpace(req.GetReason())
	if len(reason) > maxWorldReasonBytes {
		return nil, status.Errorf(codes.InvalidArgument, "reason must be <= %d bytes", maxWorldReasonBytes)
	}
	newType := req.GetNewEntityType()
	if newType == pb.EntityType_ENTITY_TYPE_UNSPECIFIED {
		newType = pb.EntityType_ENTITY_TYPE_HOST
	}
	if _, ok := pb.EntityType_name[int32(newType)]; !ok {
		return nil, status.Errorf(codes.InvalidArgument, "unknown new_entity_type %d", newType)
	}
	srcRow, err := c.loadWorldEntityRow(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	if err := c.requireProjectAccess(ctx, srcRow.vrfID); err != nil {
		return nil, err
	}
	if worldmodel.IsSupersededStatus(srcRow.status) {
		return nil, status.Errorf(codes.FailedPrecondition, "source entity %s is already superseded", sourceID)
	}
	actorID, _, _ := actorFromContext(ctx, operator)
	traceID := id.New()
	res, err := c.app.world.SplitEntityWithActor(ctx, sourceID, anchorType, anchorValue, newType, traceID, actorID, reason, c.now())
	if err != nil {
		return nil, worldGovernanceStatus(err)
	}
	return &pb.SplitEntityResponse{
		SourceEntityId: sourceID, NewEntityId: res.NewEntityID, SourceEpoch: res.SourceEpoch,
		InvalidatedApprovals: uint32(res.InvalidatedApprovals), WorldVersion: res.WorldVersion,
	}, nil
}

func findGraphNode(graph *pb.GetWorldGraphResponse, entityID string) *pb.GraphNode {
	if graph == nil {
		return nil
	}
	for _, n := range graph.GetNodes() {
		if n.GetEntityId() == entityID {
			return n
		}
	}
	return nil
}

// QueryAttackPaths computes deterministic OPSEC-weighted candidate paths for
// one VRF (or one inferred from explicit from/to entities). Superseded nodes
// are excluded and high-deception destinations are pruned.
func (c *ControlServer) QueryAttackPaths(ctx context.Context, req *pb.QueryAttackPathsRequest) (*pb.QueryAttackPathsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	fromID := strings.TrimSpace(req.GetFromEntityId())
	toID := strings.TrimSpace(req.GetToEntityId())
	vrfID := strings.TrimSpace(req.GetVrfId())
	if vrfID == "" {
		if fromID == "" && toID == "" {
			return nil, status.Error(codes.InvalidArgument, "vrf_id is required (or provide from_entity_id/to_entity_id)")
		}
		allGraph, err := c.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{})
		if err != nil {
			return nil, err
		}
		var fromVRF, toVRF string
		if fromID != "" {
			n := findGraphNode(allGraph, fromID)
			if n == nil {
				return nil, status.Errorf(codes.NotFound, "from_entity_id %q not found in accessible world graph", fromID)
			}
			fromVRF = n.GetVrfId()
		}
		if toID != "" {
			n := findGraphNode(allGraph, toID)
			if n == nil {
				return nil, status.Errorf(codes.NotFound, "to_entity_id %q not found in accessible world graph", toID)
			}
			toVRF = n.GetVrfId()
		}
		switch {
		case fromVRF != "" && toVRF != "" && fromVRF != toVRF:
			return nil, status.Errorf(codes.FailedPrecondition, "from and to entities belong to different VRF/projects (%q vs %q)", fromVRF, toVRF)
		case fromVRF != "":
			vrfID = fromVRF
		case toVRF != "":
			vrfID = toVRF
		}
		if vrfID == "" {
			return nil, status.Error(codes.InvalidArgument, "unable to infer vrf_id from from_entity_id/to_entity_id")
		}
	}
	graph, err := c.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: vrfID})
	if err != nil {
		return nil, err
	}
	for _, explicit := range []struct{ field, id string }{{"from_entity_id", fromID}, {"to_entity_id", toID}} {
		if explicit.id == "" {
			continue
		}
		n := findGraphNode(graph, explicit.id)
		if n == nil {
			return nil, status.Errorf(codes.NotFound, "%s %q not found in VRF %q", explicit.field, explicit.id, vrfID)
		}
		if worldmodel.IsSupersededStatus(n.GetStatus()) {
			return nil, status.Errorf(codes.FailedPrecondition, "%s %q is superseded and cannot be planned", explicit.field, explicit.id)
		}
	}
	maxHops := int(req.GetMaxHops())
	if maxHops == 0 {
		maxHops = worldmodel.DefaultPathMaxHops
	}
	if maxHops < 1 || maxHops > worldmodel.PathMaxHopsLimit {
		return nil, status.Errorf(codes.InvalidArgument, "max_hops must be between 1 and %d", worldmodel.PathMaxHopsLimit)
	}
	maxPaths := int(req.GetMaxPaths())
	if maxPaths == 0 {
		maxPaths = worldmodel.DefaultPathMaxPaths
	}
	if maxPaths < 1 || maxPaths > worldmodel.PathMaxPathsLimit {
		return nil, status.Errorf(codes.InvalidArgument, "max_paths must be between 1 and %d", worldmodel.PathMaxPathsLimit)
	}
	paths := worldmodel.ComputeAttackPaths(graph, worldmodel.PathQuery{
		VRFID: vrfID, FromEntityID: fromID, ToEntityID: toID,
		MaxHops: maxHops, MaxPaths: maxPaths,
	})
	resp := &pb.QueryAttackPathsResponse{
		VrfId: vrfID, WorldVersion: graph.GetWorldVersion(), Algorithm: worldPathAlgorithm,
		Paths: make([]*pb.WorldPath, 0, len(paths)),
	}
	for _, p := range paths {
		out := &pb.WorldPath{
			EdgeTypes: append([]string(nil), p.EdgeTypes...),
			Hops:      uint32(p.Hops), OpsecCost: p.OPSECCost,
			Nodes: make([]*pb.WorldPathNode, 0, len(p.Nodes)),
		}
		for _, n := range p.Nodes {
			out.Nodes = append(out.Nodes, &pb.WorldPathNode{
				EntityId: n.EntityID, EntityType: n.EntityType, VrfId: n.VRFID,
				DeceptionScore: n.DeceptionScore, StateDirty: n.StateDirty,
			})
		}
		resp.Paths = append(resp.Paths, out)
	}
	return resp, nil
}

// QueryUnexploredFrontier lists low-noise active HOST/ENDPOINT/SESSION
// candidates in one VRF for deterministic exploration prioritization.
func (c *ControlServer) QueryUnexploredFrontier(ctx context.Context, req *pb.QueryUnexploredFrontierRequest) (*pb.QueryUnexploredFrontierResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	vrfID := strings.TrimSpace(req.GetVrfId())
	if vrfID == "" {
		return nil, status.Error(codes.InvalidArgument, "vrf_id is required")
	}
	limit := int(req.GetLimit())
	if limit <= 0 {
		limit = worldmodel.DefaultFrontierLimit
	}
	if limit > worldmodel.FrontierLimitMax {
		limit = worldmodel.FrontierLimitMax
	}
	maxDeception := req.GetMaxDeceptionScore()
	if maxDeception == 0 {
		maxDeception = worldmodel.DefaultFrontierMaxDeception
	}
	if maxDeception > 100 {
		return nil, status.Error(codes.InvalidArgument, "max_deception_score must be <= 100")
	}
	graph, err := c.GetWorldGraph(ctx, &pb.GetWorldGraphRequest{VrfId: vrfID})
	if err != nil {
		return nil, err
	}
	frontier := worldmodel.ComputeUnexploredFrontier(graph, worldmodel.FrontierQuery{
		VRFID: vrfID, Limit: limit, MaxDeceptionScore: maxDeception,
	})
	resp := &pb.QueryUnexploredFrontierResponse{
		VrfId: vrfID, WorldVersion: graph.GetWorldVersion(),
		Frontier: make([]*pb.WorldFrontierNode, 0, len(frontier)),
	}
	for _, item := range frontier {
		resp.Frontier = append(resp.Frontier, &pb.WorldFrontierNode{
			EntityId: item.EntityID, EntityType: item.EntityType, VrfId: item.VRFID,
			DeceptionScore: item.DeceptionScore, StateDirty: item.StateDirty,
			OutgoingEdges: uint32(item.OutgoingEdges), IncomingEdges: uint32(item.IncomingEdges),
		})
	}
	return resp, nil
}
