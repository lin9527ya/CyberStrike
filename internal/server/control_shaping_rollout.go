package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func (c *ControlServer) StartShapingRollout(ctx context.Context, req *pb.StartShapingRolloutRequest) (*pb.StartShapingRolloutResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	listenerID := strings.TrimSpace(req.GetListenerId())
	profileID := strings.TrimSpace(req.GetProfileId())
	if listenerID == "" || profileID == "" {
		return nil, status.Error(codes.InvalidArgument, "listener_id and profile_id required")
	}
	if req.GetVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "version must be > 0")
	}
	if err := c.requireListenerAccess(ctx, listenerID); err != nil {
		return nil, err
	}
	normalizedSpec := ""
	if strings.TrimSpace(req.GetSpecJson()) != "" {
		normalizedSpec, err = normalizeRolloutSpec(req.GetSpecJson())
		if err != nil {
			return nil, err
		}
	}
	maxFailures, probeTimeout, drainTimeout, err := validateShapingRolloutParams(req)
	if err != nil {
		return nil, err
	}
	rollout, err := c.app.shapingRollouts().Start(ctx, operator, listenerID, profileID, req.GetVersion(),
		normalizedSpec, req.GetCanarySessionIds(), maxFailures, probeTimeout, drainTimeout)
	if err != nil {
		return nil, err
	}
	return &pb.StartShapingRolloutResponse{Rollout: rollout}, nil
}

func (c *ControlServer) GetShapingRollout(ctx context.Context, req *pb.GetShapingRolloutRequest) (*pb.GetShapingRolloutResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	rolloutID := strings.TrimSpace(req.GetRolloutId())
	if rolloutID == "" {
		return nil, status.Error(codes.InvalidArgument, "rollout_id required")
	}
	rollout, err := c.app.shapingRollouts().Get(ctx, rolloutID)
	if err != nil {
		return nil, err
	}
	if err := c.requireListenerAccess(ctx, rollout.GetListenerId()); err != nil {
		return nil, err
	}
	return &pb.GetShapingRolloutResponse{Rollout: rollout}, nil
}

func (c *ControlServer) ListShapingRollouts(ctx context.Context, req *pb.ListShapingRolloutsRequest) (*pb.ListShapingRolloutsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	listenerID := strings.TrimSpace(req.GetListenerId())
	if listenerID != "" {
		if err := c.requireListenerAccess(ctx, listenerID); err != nil {
			return nil, err
		}
	}
	rollouts, err := c.app.shapingRollouts().List(ctx, listenerID, req.GetLimit())
	if err != nil {
		return nil, err
	}
	// Project-scoped accounts only see rollouts for listeners in their scope.
	allowed := map[string]bool{}
	if listenerID == "" {
		rows, qerr := c.app.store.DB().QueryContext(ctx, `SELECT listener_id, vrf_id FROM listeners`)
		if qerr == nil {
			defer rows.Close()
			for rows.Next() {
				var lid, vrf string
				if rows.Scan(&lid, &vrf) == nil && c.projectAllowed(ctx, vrf) {
					allowed[lid] = true
				}
			}
		}
	}
	filtered := rollouts[:0]
	for _, r := range rollouts {
		if listenerID != "" || allowed[r.GetListenerId()] {
			filtered = append(filtered, r)
		}
	}
	return &pb.ListShapingRolloutsResponse{Rollouts: filtered}, nil
}

func (c *ControlServer) CommitShapingRollout(ctx context.Context, req *pb.CommitShapingRolloutRequest) (*pb.CommitShapingRolloutResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	rolloutID := strings.TrimSpace(req.GetRolloutId())
	if rolloutID == "" {
		return nil, status.Error(codes.InvalidArgument, "rollout_id required")
	}
	if err := c.requireRolloutAccess(ctx, rolloutID); err != nil {
		return nil, err
	}
	rollout, err := c.app.shapingRollouts().ManualCommit(ctx, operator, rolloutID, req.GetReason())
	if err != nil {
		return nil, err
	}
	return &pb.CommitShapingRolloutResponse{Rollout: rollout}, nil
}

func (c *ControlServer) RollbackShapingRollout(ctx context.Context, req *pb.RollbackShapingRolloutRequest) (*pb.RollbackShapingRolloutResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	rolloutID := strings.TrimSpace(req.GetRolloutId())
	if rolloutID == "" {
		return nil, status.Error(codes.InvalidArgument, "rollout_id required")
	}
	if err := c.requireRolloutAccess(ctx, rolloutID); err != nil {
		return nil, err
	}
	rollout, err := c.app.shapingRollouts().ManualRollback(ctx, operator, rolloutID, req.GetReason())
	if err != nil {
		return nil, err
	}
	return &pb.RollbackShapingRolloutResponse{Rollout: rollout}, nil
}

func (c *ControlServer) requireRolloutAccess(ctx context.Context, rolloutID string) error {
	var listenerID string
	err := c.app.store.DB().QueryRowContext(ctx, `SELECT listener_id FROM shaping_rollouts WHERE rollout_id = ?`, rolloutID).Scan(&listenerID)
	if errors.Is(err, sql.ErrNoRows) {
		return status.Error(codes.NotFound, "shaping rollout not found")
	}
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	return c.requireListenerAccess(ctx, listenerID)
}
