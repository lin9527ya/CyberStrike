package server

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func (c *ControlServer) serverKeyRingOrError() (*serverKeyRing, error) {
	if c.app.serverKeys == nil {
		return nil, status.Error(codes.FailedPrecondition, "server key ring is not initialized")
	}
	return c.app.serverKeys, nil
}

// GetServerKeyStatus reports the current/previous/pending static key slots
// and how many non-closed sessions still use the current or previous slot.
func (c *ControlServer) GetServerKeyStatus(ctx context.Context, _ *pb.GetServerKeyStatusRequest) (*pb.GetServerKeyStatusResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	ring, err := c.serverKeyRingOrError()
	if err != nil {
		return nil, err
	}
	st := ring.Status()
	resp := &pb.GetServerKeyStatusResponse{
		ColdRootConfigured: len(c.app.coldRootPubKey) == ed25519.PublicKeySize,
	}
	addSlot := func(epoch uint32, pub []byte, statusName string, announcedAt, retireAfter time.Time) {
		if epoch == 0 {
			return
		}
		slot := &pb.ServerKeySlotInfo{
			Epoch: epoch, PublicKey: append([]byte(nil), pub...), Status: statusName,
		}
		if !announcedAt.IsZero() {
			slot.AnnouncedAt = timestamppb.New(announcedAt)
		}
		if !retireAfter.IsZero() {
			slot.RetireAfter = timestamppb.New(retireAfter)
		}
		resp.Slots = append(resp.Slots, slot)
	}
	addSlot(st.CurrentEpoch, st.CurrentPublic, "current", st.CurrentAnnouncedAt, time.Time{})
	addSlot(st.PreviousEpoch, st.PreviousPublic, "previous", st.PreviousAnnouncedAt, st.PreviousRetireAfter)
	addSlot(st.PendingEpoch, st.PendingPublic, "pending", time.Time{}, time.Time{})

	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT server_key_epoch, COUNT(1) FROM sessions WHERE state != 'CLOSED' GROUP BY server_key_epoch`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	for rows.Next() {
		var epoch, n uint32
		if err := rows.Scan(&epoch, &n); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		switch epoch {
		case st.CurrentEpoch:
			resp.SessionsCurrent = n
		case st.PreviousEpoch:
			resp.SessionsPrevious = n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

// PrepareServerKeyRotation generates (or returns) the pending next-epoch
// server static keypair. Nothing changes for implants until it is activated
// with a cold-root signature.
func (c *ControlServer) PrepareServerKeyRotation(ctx context.Context, _ *pb.PrepareServerKeyRotationRequest) (*pb.PrepareServerKeyRotationResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	ring, err := c.serverKeyRingOrError()
	if err != nil {
		return nil, err
	}
	if len(c.app.coldRootPubKey) != ed25519.PublicKeySize {
		return nil, status.Error(codes.FailedPrecondition, errServerKeyColdRootMissing.Error())
	}
	pendingEpoch, pendingPub, currentEpoch, err := ring.Prepare()
	if err != nil {
		if errors.Is(err, errServerKeyPreviousActive) {
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"pending_epoch": pendingEpoch, "pending_public_key": base64.StdEncoding.EncodeToString(pendingPub),
		"current_epoch": currentEpoch,
	})
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "server_key.prepare",
			"server", c.app.serverID, detail, now.UnixMilli())
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.PrepareServerKeyRotationResponse{
		PendingEpoch: pendingEpoch, PendingPublicKey: pendingPub, CurrentEpoch: currentEpoch,
	}, nil
}

// ActivateServerKeyRotation verifies the cold-root signature over the
// prepared pending key, makes it the current static key and schedules the old
// key for retirement after the configured grace period.
func (c *ControlServer) ActivateServerKeyRotation(ctx context.Context, req *pb.ActivateServerKeyRotationRequest) (*pb.ActivateServerKeyRotationResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	ring, err := c.serverKeyRingOrError()
	if err != nil {
		return nil, err
	}
	epoch := req.GetEpoch()
	publicKey := req.GetPublicKey()
	signature := req.GetSignature()
	if epoch == 0 {
		return nil, status.Error(codes.InvalidArgument, "epoch required")
	}
	if len(publicKey) != 32 {
		return nil, status.Error(codes.InvalidArgument, "public_key must be 32 bytes")
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, status.Error(codes.InvalidArgument, "signature must be 64 bytes")
	}
	previousEpoch, retireAfter, err := ring.Activate(epoch, publicKey, signature, c.app.coldRootPubKey, c.app.cfg.ServerKeyRetireGrace)
	if err != nil {
		switch {
		case errors.Is(err, errServerKeyColdRootMissing),
			errors.Is(err, errServerKeyNoPending),
			errors.Is(err, errServerKeyPendingMismatch),
			errors.Is(err, errServerKeyPreviousActive):
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		case errors.Is(err, errServerKeyBadSignature):
			return nil, status.Error(codes.PermissionDenied, err.Error())
		default:
			return nil, status.Error(codes.Internal, err.Error())
		}
	}
	now := c.now()
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"epoch": epoch, "public_key": base64.StdEncoding.EncodeToString(publicKey),
		"previous_epoch": previousEpoch, "retire_after": retireAfter.UTC().Format(time.RFC3339),
	})
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "server_key.activate",
			"server", c.app.serverID, detail, now.UnixMilli()); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "server.key_rotated", "server", c.app.serverID, traceID, detail, now.UnixMilli())
		return err
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	currentEpoch, _, _ := ring.Current()
	return &pb.ActivateServerKeyRotationResponse{
		CurrentEpoch: currentEpoch, CurrentPublicKey: append([]byte(nil), publicKey...),
		PreviousEpoch: previousEpoch, RetireAfter: timestamppb.New(retireAfter),
	}, nil
}

// RetireServerKey drops the previous key slot. Without force it enforces both
// the grace period and zero non-closed sessions still bound to that epoch.
func (c *ControlServer) RetireServerKey(ctx context.Context, req *pb.RetireServerKeyRequest) (*pb.RetireServerKeyResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	ring, err := c.serverKeyRingOrError()
	if err != nil {
		return nil, err
	}
	epoch := req.GetEpoch()
	if epoch == 0 {
		return nil, status.Error(codes.InvalidArgument, "epoch required")
	}
	var sessionsOnEpoch int
	if err := c.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM sessions WHERE state != 'CLOSED' AND server_key_epoch = ?`, epoch).Scan(&sessionsOnEpoch); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	now := c.now()
	currentEpoch, retiredPublic, err := ring.Retire(epoch, req.GetForce(), sessionsOnEpoch, now)
	if err != nil {
		switch {
		case errors.Is(err, errServerKeyNoPrevious),
			errors.Is(err, errServerKeyWrongPrevious),
			errors.Is(err, errServerKeyGraceNotElapsed),
			errors.Is(err, errServerKeySessionsActive):
			return nil, status.Error(codes.FailedPrecondition, err.Error())
		default:
			return nil, status.Error(codes.Internal, err.Error())
		}
	}
	traceID := id.New()
	detail, _ := json.Marshal(map[string]any{
		"epoch": epoch, "force": req.GetForce(), "sessions_on_retired": sessionsOnEpoch,
		"current_epoch": currentEpoch, "retired_public_key": base64.StdEncoding.EncodeToString(retiredPublic),
	})
	if err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "server_key.retire",
			"server", c.app.serverID, detail, now.UnixMilli()); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "server.key_retired", "server", c.app.serverID, traceID, detail, now.UnixMilli())
		return err
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.RetireServerKeyResponse{
		RetiredEpoch: epoch, CurrentEpoch: currentEpoch, SessionsOnRetired: uint32(sessionsOnEpoch),
	}, nil
}
