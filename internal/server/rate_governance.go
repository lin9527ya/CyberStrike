package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	defaultRateLockWindowSec = 60
	maxRateLockWindowSec     = 24 * 60 * 60
	defaultRateLockTTLSec    = 600
	maxRateLockTTLSec        = 7 * 24 * 60 * 60
	maxRateLockReqPerWindow  = 1_000_000
	maxRateLockKeyLen        = 512

	maxTrafficBlobKbps    = 1_048_576 // KiB/s (~1 GiB/s)
	maxTrafficTasksPerMin = 60_000
)

func scanTargetRateLock(row interface{ Scan(...any) error }) (*pb.TargetRateLock, error) {
	var lock pb.TargetRateLock
	var windowStart, expires int64
	var windowSec uint32
	if err := row.Scan(&lock.LockKey, &lock.ActiveHolderId, &windowStart, &lock.WindowReqCount,
		&lock.MaxReqPerWindow, &expires, &windowSec); err != nil {
		return nil, err
	}
	lock.WindowStartAt = timestamppb.New(time.UnixMilli(windowStart).UTC())
	lock.ExpiresAt = timestamppb.New(time.UnixMilli(expires).UTC())
	lock.WindowSeconds = windowSec
	return &lock, nil
}

func (c *ControlServer) loadTargetRateLock(ctx context.Context, key string) (*pb.TargetRateLock, error) {
	lock, err := scanTargetRateLock(c.app.store.DB().QueryRowContext(ctx, `
SELECT lock_key, active_holder_id, window_start_at, window_req_count, max_req_per_window, expires_at, window_seconds
FROM target_rate_locks WHERE lock_key = ?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "target rate lock not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return lock, nil
}

func validateRateLockKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return "", errors.New("lock_key required")
	}
	if len(key) > maxRateLockKeyLen {
		return "", errors.New("lock_key too long (max 512)")
	}
	if utf8.RuneCountInString(key) > maxRateLockKeyLen {
		return "", errors.New("lock_key too long")
	}
	for _, r := range key {
		if r == 0 || r < 0x20 || r == 0x7f {
			return "", errors.New("lock_key contains control characters")
		}
	}
	return key, nil
}

func validateRateLockWindow(raw uint32) (uint32, error) {
	sec := raw
	if sec == 0 {
		sec = defaultRateLockWindowSec
	}
	if sec > maxRateLockWindowSec {
		return 0, status.Errorf(codes.InvalidArgument, "window_seconds must be between 1 and %d", maxRateLockWindowSec)
	}
	return sec, nil
}

func validateRateLockTTL(raw uint32) (uint32, error) {
	sec := raw
	if sec == 0 {
		sec = defaultRateLockTTLSec
	}
	if sec == 0 || sec > maxRateLockTTLSec {
		return 0, status.Errorf(codes.InvalidArgument, "ttl_seconds must be between 1 and %d", maxRateLockTTLSec)
	}
	return sec, nil
}

func (c *ControlServer) ListTargetRateLocks(ctx context.Context, _ *pb.ListTargetRateLocksRequest) (*pb.ListTargetRateLocksResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	nowMs := c.now().UTC().UnixMilli()
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT lock_key, active_holder_id, window_start_at, window_req_count, max_req_per_window, expires_at, window_seconds
FROM target_rate_locks WHERE expires_at > ? ORDER BY lock_key`, nowMs)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListTargetRateLocksResponse{}
	for rows.Next() {
		lock, err := scanTargetRateLock(rows)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Locks = append(resp.Locks, lock)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) AcquireTargetRateLock(ctx context.Context, req *pb.AcquireTargetRateLockRequest) (*pb.AcquireTargetRateLockResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to manage target rate locks")
	}
	key, err := validateRateLockKey(req.GetLockKey())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	maxReq := req.GetMaxReqPerWindow()
	if maxReq == 0 {
		maxReq = 1
	}
	if maxReq > maxRateLockReqPerWindow {
		return nil, status.Errorf(codes.InvalidArgument, "max_req_per_window must be <= %d", maxRateLockReqPerWindow)
	}
	windowSec, err := validateRateLockWindow(req.GetWindowSeconds())
	if err != nil {
		return nil, err
	}
	ttlSec, err := validateRateLockTTL(req.GetTtlSeconds())
	if err != nil {
		return nil, err
	}
	holder := strings.TrimSpace(operator)
	if holder == "" {
		holder = "admin"
	}
	now := c.now().UTC()
	nowMs := now.UnixMilli()
	expiresAt := nowMs + int64(ttlSec)*1000
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existingHolder string
		var existingExpires, windowStart int64
		var count uint32
		qerr := tx.QueryRowContext(ctx, `
SELECT active_holder_id, expires_at, window_start_at, window_req_count FROM target_rate_locks WHERE lock_key = ?`, key).
			Scan(&existingHolder, &existingExpires, &windowStart, &count)
		switch {
		case errors.Is(qerr, sql.ErrNoRows):
			if _, err := tx.ExecContext(ctx, `
INSERT INTO target_rate_locks (lock_key, active_holder_id, window_start_at, window_req_count, max_req_per_window, expires_at, window_seconds)
VALUES (?, ?, ?, 0, ?, ?, ?)`, key, holder, nowMs, maxReq, expiresAt, windowSec); err != nil {
				return err
			}
		case qerr != nil:
			return qerr
		case existingExpires <= nowMs:
			// Expired row: adopt it as a fresh lock for the caller.
			if _, err := tx.ExecContext(ctx, `
UPDATE target_rate_locks SET active_holder_id = ?, window_start_at = ?, window_req_count = 0,
       max_req_per_window = ?, expires_at = ?, window_seconds = ? WHERE lock_key = ?`,
				holder, nowMs, maxReq, expiresAt, windowSec, key); err != nil {
				return err
			}
		case existingHolder != holder:
			return status.Errorf(codes.FailedPrecondition,
				"target rate lock %q is held by %q until %s", key, existingHolder,
				time.UnixMilli(existingExpires).UTC().Format(time.RFC3339))
		default:
			if _, err := tx.ExecContext(ctx, `
UPDATE target_rate_locks SET max_req_per_window = ?, expires_at = ?, window_seconds = ? WHERE lock_key = ?`,
				maxReq, expiresAt, windowSec, key); err != nil {
				return err
			}
		}
		detail, _ := json.Marshal(map[string]any{
			"lock_key": key, "holder": holder, "max_req_per_window": maxReq,
			"window_seconds": windowSec, "ttl_seconds": ttlSec, "expires_at": expiresAt,
		})
		traceID := csid.New()
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", holder, "target_ratelock.acquire",
			"target_ratelock", key, detail, nowMs); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "target_ratelock.acquired", "target_ratelock", key, traceID, detail, nowMs)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	lock, err := c.loadTargetRateLock(ctx, key)
	if err != nil {
		return nil, err
	}
	return &pb.AcquireTargetRateLockResponse{Lock: lock}, nil
}

func (c *ControlServer) RenewTargetRateLock(ctx context.Context, req *pb.RenewTargetRateLockRequest) (*pb.RenewTargetRateLockResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to manage target rate locks")
	}
	key, err := validateRateLockKey(req.GetLockKey())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	ttlSec, err := validateRateLockTTL(req.GetTtlSeconds())
	if err != nil {
		return nil, err
	}
	holder := strings.TrimSpace(operator)
	if holder == "" {
		holder = "admin"
	}
	now := c.now().UTC()
	nowMs := now.UnixMilli()
	expiresAt := nowMs + int64(ttlSec)*1000
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existingHolder string
		var existingExpires int64
		qerr := tx.QueryRowContext(ctx, `SELECT active_holder_id, expires_at FROM target_rate_locks WHERE lock_key = ?`, key).
			Scan(&existingHolder, &existingExpires)
		if errors.Is(qerr, sql.ErrNoRows) {
			return status.Error(codes.NotFound, "target rate lock not found")
		}
		if qerr != nil {
			return qerr
		}
		if existingExpires <= nowMs {
			return status.Error(codes.FailedPrecondition, "target rate lock has expired")
		}
		if existingHolder != holder && !teamPrivileged(p) {
			return status.Errorf(codes.PermissionDenied, "target rate lock %q is held by %q", key, existingHolder)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE target_rate_locks SET expires_at = ? WHERE lock_key = ?`, expiresAt, key); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"lock_key": key, "holder": existingHolder, "ttl_seconds": ttlSec, "expires_at": expiresAt})
		traceID := csid.New()
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", holder, "target_ratelock.renew",
			"target_ratelock", key, detail, nowMs); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "target_ratelock.renewed", "target_ratelock", key, traceID, detail, nowMs)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	lock, err := c.loadTargetRateLock(ctx, key)
	if err != nil {
		return nil, err
	}
	return &pb.RenewTargetRateLockResponse{Lock: lock}, nil
}

func (c *ControlServer) ReleaseTargetRateLock(ctx context.Context, req *pb.ReleaseTargetRateLockRequest) (*pb.ReleaseTargetRateLockResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to manage target rate locks")
	}
	key, err := validateRateLockKey(req.GetLockKey())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	holder := strings.TrimSpace(operator)
	if holder == "" {
		holder = "admin"
	}
	nowMs := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existingHolder string
		qerr := tx.QueryRowContext(ctx, `SELECT active_holder_id FROM target_rate_locks WHERE lock_key = ?`, key).Scan(&existingHolder)
		if errors.Is(qerr, sql.ErrNoRows) {
			return status.Error(codes.NotFound, "target rate lock not found")
		}
		if qerr != nil {
			return qerr
		}
		if existingHolder != holder && !teamPrivileged(p) {
			return status.Errorf(codes.PermissionDenied, "target rate lock %q is held by %q", key, existingHolder)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM target_rate_locks WHERE lock_key = ?`, key); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"lock_key": key, "previous_holder": existingHolder, "released_by": holder})
		traceID := csid.New()
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", holder, "target_ratelock.release",
			"target_ratelock", key, detail, nowMs); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "target_ratelock.released", "target_ratelock", key, traceID, detail, nowMs)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.ReleaseTargetRateLockResponse{}, nil
}

// SetSessionTrafficPolicy stores one session's soft upload/task-dispatch rate
// override. Both zero clears the override while still advancing generation so
// the gateway emits a zeroed TrafficPolicy frame (revert to unlimited).
func (c *ControlServer) SetSessionTrafficPolicy(ctx context.Context, req *pb.SetSessionTrafficPolicyRequest) (*pb.SetSessionTrafficPolicyResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to set traffic policy")
	}
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id required")
	}
	if err := c.requireSessionAccess(ctx, sessionID); err != nil {
		return nil, err
	}
	blobKbps := req.GetBlobKbps()
	if blobKbps > maxTrafficBlobKbps {
		return nil, status.Errorf(codes.InvalidArgument, "blob_kbps must be between 0 and %d", maxTrafficBlobKbps)
	}
	tasksPerMin := req.GetTasksPerMin()
	if tasksPerMin > maxTrafficTasksPerMin {
		return nil, status.Errorf(codes.InvalidArgument, "tasks_per_min must be between 0 and %d", maxTrafficTasksPerMin)
	}
	clearing := blobKbps == 0 && tasksPerMin == 0
	now := c.now().UTC()
	nowMs := now.UnixMilli()
	var generation uint32
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var state string
		var gen uint32
		qerr := tx.QueryRowContext(ctx, `SELECT state, traffic_generation FROM sessions WHERE session_id = ?`, sessionID).Scan(&state, &gen)
		if errors.Is(qerr, sql.ErrNoRows) {
			return status.Errorf(codes.NotFound, "session %q not found", sessionID)
		}
		if qerr != nil {
			return qerr
		}
		if state == "CLOSED" {
			return status.Errorf(codes.FailedPrecondition, "session %q is closed", sessionID)
		}
		generation = gen + 1
		if clearing {
			if _, err := tx.ExecContext(ctx, `
UPDATE sessions SET traffic_blob_kbps = 0, traffic_tasks_per_min = 0, traffic_generation = ? WHERE session_id = ?`,
				generation, sessionID); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `
UPDATE sessions SET traffic_blob_kbps = ?, traffic_tasks_per_min = ?, traffic_generation = ? WHERE session_id = ?`,
				blobKbps, tasksPerMin, generation, sessionID); err != nil {
				return err
			}
		}
		detail, _ := json.Marshal(map[string]any{
			"session_id": sessionID, "blob_kbps": blobKbps, "tasks_per_min": tasksPerMin,
			"generation": generation, "cleared": clearing,
		})
		traceID := csid.New()
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "session.traffic_policy",
			"session", sessionID, detail, nowMs); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "session.traffic_policy", "session", sessionID, traceID, detail, nowMs)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.SetSessionTrafficPolicyResponse{
		SessionId: sessionID, BlobKbps: blobKbps, TasksPerMin: tasksPerMin,
		Generation: generation, Cleared: clearing,
	}, nil
}
