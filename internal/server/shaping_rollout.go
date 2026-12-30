package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	rolloutStepBytecodePush = "BYTECODE_PUSH"
	rolloutStepCanaryProbe  = "CANARY_PROBE"
	rolloutStepCommitted    = "COMMITTED"
	rolloutStepRolledBack   = "ROLLED_BACK"

	rolloutStatusInProgress = "IN_PROGRESS"
	rolloutStatusCommitted  = "COMMITTED"
	rolloutStatusRolledBack = "ROLLED_BACK"

	rolloutDefaultMaxFailures   = 2
	rolloutDefaultProbeTimeout  = 60
	rolloutDefaultDrainTimeout  = 60
	rolloutMaxCanarySessions    = 32
	rolloutAutoSelectedSessions = 8
)

type rolloutBaselineRef struct {
	ProfileID string `json:"profile_id"`
	Version   uint32 `json:"version"`
}

type shapingRolloutRow struct {
	RolloutID       string
	ListenerID      string
	ProfileID       string
	Version         uint32
	Baseline        []rolloutBaselineRef
	Step            string
	Status          string
	CanarySessions  []string
	Succeeded       []string
	ProbeFailures   uint32
	MaxFailures     uint32
	ProbeTimeoutSec uint32
	DrainTimeoutSec uint32
	LastError       string
	Reason          string
	OperatorID      string
	TraceID         string
	CreatedAt       int64
	UpdatedAt       int64
	DeadlineAt      int64
	CompletedAt     int64
	DrainUntil      int64
	DrainedAt       int64
}

const shapingRolloutColumns = `
rollout_id, listener_id, profile_id, candidate_version, baseline_json, step, status,
canary_sessions_json, succeeded_sessions_json, probe_failures, max_failures,
probe_timeout_sec, drain_timeout_sec, last_error, reason, operator_id, trace_id,
created_at, updated_at, deadline_at, completed_at, drain_until, drained_at`

type rolloutScanner interface {
	Scan(dest ...any) error
}

func scanShapingRollout(sc rolloutScanner) (*shapingRolloutRow, error) {
	var row shapingRolloutRow
	var baselineJSON, canaryJSON, succeededJSON string
	if err := sc.Scan(
		&row.RolloutID, &row.ListenerID, &row.ProfileID, &row.Version,
		&baselineJSON, &row.Step, &row.Status, &canaryJSON, &succeededJSON,
		&row.ProbeFailures, &row.MaxFailures, &row.ProbeTimeoutSec, &row.DrainTimeoutSec,
		&row.LastError, &row.Reason, &row.OperatorID, &row.TraceID,
		&row.CreatedAt, &row.UpdatedAt, &row.DeadlineAt, &row.CompletedAt, &row.DrainUntil, &row.DrainedAt,
	); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(baselineJSON), &row.Baseline); err != nil {
		row.Baseline = nil
	}
	if err := json.Unmarshal([]byte(canaryJSON), &row.CanarySessions); err != nil {
		row.CanarySessions = nil
	}
	if err := json.Unmarshal([]byte(succeededJSON), &row.Succeeded); err != nil {
		row.Succeeded = nil
	}
	return &row, nil
}

type rolloutQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func loadShapingRollout(ctx context.Context, q rolloutQuerier, rolloutID string) (*shapingRolloutRow, error) {
	row, err := scanShapingRollout(q.QueryRowContext(ctx,
		`SELECT `+shapingRolloutColumns+` FROM shaping_rollouts WHERE rollout_id = ?`, rolloutID))
	if err != nil {
		return nil, err
	}
	return row, nil
}

func (r *shapingRolloutRow) baselineJSON() string {
	b, _ := json.Marshal(r.Baseline)
	if len(b) == 0 || string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func mustJSONList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (r *shapingRolloutRow) toProto() *pb.ShapingRollout {
	out := &pb.ShapingRollout{
		RolloutId:           r.RolloutID,
		ListenerId:          r.ListenerID,
		ProfileId:           r.ProfileID,
		Version:             r.Version,
		Step:                r.Step,
		Status:              r.Status,
		CanarySessionIds:    append([]string(nil), r.CanarySessions...),
		SucceededSessionIds: append([]string(nil), r.Succeeded...),
		ProbeFailures:       r.ProbeFailures,
		MaxFailures:         r.MaxFailures,
		ProbeTimeoutSec:     r.ProbeTimeoutSec,
		DrainTimeoutSec:     r.DrainTimeoutSec,
		LastError:           r.LastError,
		Reason:              r.Reason,
		OperatorId:          r.OperatorID,
		TraceId:             r.TraceID,
		CreatedAt:           rolloutTimestamp(r.CreatedAt),
		UpdatedAt:           rolloutTimestamp(r.UpdatedAt),
		DeadlineAt:          rolloutTimestamp(r.DeadlineAt),
		CompletedAt:         rolloutTimestamp(r.CompletedAt),
		DrainUntil:          rolloutTimestamp(r.DrainUntil),
		Drained:             r.DrainedAt > 0,
	}
	for _, ref := range r.Baseline {
		out.BaselineRefs = append(out.BaselineRefs, fmt.Sprintf("%s@%d", ref.ProfileID, ref.Version))
	}
	return out
}

func rolloutTimestamp(ms int64) *timestamppb.Timestamp {
	if ms <= 0 {
		return nil
	}
	return timestamppb.New(time.UnixMilli(ms).UTC())
}

// shapingRolloutService owns the persisted four-step shaping canary state
// machine. Transitions are serialized in-process and committed in single
// SQLite write transactions; edge profile pushes happen after commit.
type shapingRolloutService struct {
	app *App
	mu  sync.Mutex
	now func() time.Time
}

func (a *App) shapingRollouts() *shapingRolloutService {
	a.rolloutOnce.Do(func() {
		a.rolloutMgr = &shapingRolloutService{app: a, now: func() time.Time { return time.Now().UTC() }}
	})
	return a.rolloutMgr
}

func (s *shapingRolloutService) currentTime() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *shapingRolloutService) pushEdges() {
	if s.app == nil || s.app.edgeHub == nil {
		return
	}
	if err := s.app.edgeHub.PushProfiles(); err != nil {
		s.app.logger.Warn("push shaping profiles to edges failed", "err", err)
	}
}

func (s *shapingRolloutService) appendRolloutEvent(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow, operator, action, topic, traceID string, extra map[string]any, now time.Time) error {
	detail := map[string]any{
		"rollout_id": row.RolloutID, "listener_id": row.ListenerID,
		"profile_id": row.ProfileID, "version": row.Version,
		"step": row.Step, "status": row.Status,
		"probe_failures": row.ProbeFailures,
		"succeeded":      row.Succeeded,
		"reason":         row.Reason, "last_error": row.LastError,
	}
	for k, v := range extra {
		detail[k] = v
	}
	raw, _ := json.Marshal(detail)
	if err := store.AppendAudit(ctx, tx, traceID, "SYSTEM", operator, action, "profile_rollout", row.RolloutID, raw, now.UnixMilli()); err != nil {
		return err
	}
	if topic != "" {
		if _, err := store.AppendOutbox(ctx, tx, topic, "listener", row.ListenerID, traceID, raw, now.UnixMilli()); err != nil {
			return err
		}
	}
	return nil
}

func enqueueRolloutDirectiveTx(ctx context.Context, tx *sql.Tx, sessionID, kind, rolloutID string,
	dir *pb.ShapingProfileDirective, now time.Time) error {
	payload, err := proto.Marshal(&pb.ControlMessage{
		Body: &pb.ControlMessage_ShapingDirective{ShapingDirective: dir},
	})
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO control_outbox (session_id, kind, task_id, payload_blob, created_at) VALUES (?, ?, ?, ?, ?)`,
		sessionID, kind, rolloutID, payload, now.UnixMilli())
	return err
}

func validateShapingRolloutParams(req *pb.StartShapingRolloutRequest) (maxFailures, probeTimeout, drainTimeout uint32, err error) {
	maxFailures = req.GetMaxFailures()
	if maxFailures == 0 {
		maxFailures = rolloutDefaultMaxFailures
	}
	if maxFailures > 10 {
		return 0, 0, 0, status.Error(codes.InvalidArgument, "max_failures must be <= 10")
	}
	probeTimeout = req.GetProbeTimeoutSec()
	if probeTimeout == 0 {
		probeTimeout = rolloutDefaultProbeTimeout
	}
	if probeTimeout > 3600 {
		return 0, 0, 0, status.Error(codes.InvalidArgument, "probe_timeout_sec must be <= 3600")
	}
	drainTimeout = req.GetDrainTimeoutSec()
	if drainTimeout == 0 {
		drainTimeout = rolloutDefaultDrainTimeout
	}
	if drainTimeout > 86400 {
		return 0, 0, 0, status.Error(codes.InvalidArgument, "drain_timeout_sec must be <= 86400")
	}
	return maxFailures, probeTimeout, drainTimeout, nil
}

func normalizeRolloutSpec(raw string) (string, error) {
	spec, err := shaping.Parse([]byte(raw))
	if err != nil {
		return "", status.Error(codes.InvalidArgument, err.Error())
	}
	b, err := json.Marshal(spec)
	if err != nil {
		return "", status.Error(codes.Internal, err.Error())
	}
	return string(b), nil
}

// Start performs step 1 (edge dual-mount by activating the candidate while
// baseline profiles stay active) and enqueues step 2 STAGE directives to the
// chosen canary sessions.
func (s *shapingRolloutService) Start(ctx context.Context, operator, listenerID, profileID string, version uint32,
	normalizedSpec string, canaryIDs []string, maxFailures, probeTimeoutSec, drainTimeoutSec uint32) (*pb.ShapingRollout, error) {
	s.mu.Lock()
	var row *shapingRolloutRow
	var push bool
	now := s.currentTime()
	err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existingID string
		err := tx.QueryRowContext(ctx, `SELECT rollout_id FROM shaping_rollouts WHERE listener_id = ? AND status = ?`,
			listenerID, rolloutStatusInProgress).Scan(&existingID)
		if err == nil {
			return status.Errorf(codes.FailedPrecondition, "shaping rollout %s already in progress for listener", existingID)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var gateKey []byte
		if err := tx.QueryRowContext(ctx, `SELECT edge_gate_key FROM listeners WHERE listener_id = ?`, listenerID).Scan(&gateKey); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return status.Error(codes.NotFound, "listener not found")
			}
			return err
		}
		if len(gateKey) != 32 {
			return status.Error(codes.FailedPrecondition, "listener has no edge gate key")
		}

		var storedListener, storedSpec string
		err = tx.QueryRowContext(ctx, `SELECT listener_id, spec_json FROM shaping_profiles WHERE profile_id = ? AND version = ?`,
			profileID, version).Scan(&storedListener, &storedSpec)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if normalizedSpec == "" {
				return status.Error(codes.NotFound, "candidate shaping profile not found; provide spec_json")
			}
			if _, err := tx.ExecContext(ctx, `
INSERT INTO shaping_profiles (profile_id, version, listener_id, spec_json, active, created_at, updated_at)
VALUES (?, ?, ?, ?, 1, ?, ?)`,
				profileID, version, listenerID, normalizedSpec, now.UnixMilli(), now.UnixMilli()); err != nil {
				return err
			}
			storedSpec = normalizedSpec
		case err != nil:
			return err
		default:
			if storedListener != listenerID {
				return status.Errorf(codes.FailedPrecondition, "profile %s@%d belongs to another listener", profileID, version)
			}
			if normalizedSpec != "" {
				storedSpec = normalizedSpec
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE shaping_profiles SET spec_json = ?, active = 1, updated_at = ? WHERE profile_id = ? AND version = ?`,
				storedSpec, now.UnixMilli(), profileID, version); err != nil {
				return err
			}
		}

		// Snapshot the profiles that are currently active so commit can drain
		// them and rollback can restore them exactly.
		rows, err := tx.QueryContext(ctx, `
SELECT profile_id, version FROM shaping_profiles
WHERE listener_id = ? AND active = 1 AND NOT (profile_id = ? AND version = ?)
ORDER BY profile_id, version`, listenerID, profileID, version)
		if err != nil {
			return err
		}
		var baseline []rolloutBaselineRef
		for rows.Next() {
			var ref rolloutBaselineRef
			if err := rows.Scan(&ref.ProfileID, &ref.Version); err != nil {
				rows.Close()
				return err
			}
			baseline = append(baseline, ref)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		canary, err := resolveCanarySessionsTx(ctx, tx, listenerID, canaryIDs)
		if err != nil {
			return err
		}
		traceID := id.New()
		row = &shapingRolloutRow{
			RolloutID: id.New(), ListenerID: listenerID, ProfileID: profileID, Version: version,
			Baseline: baseline, Step: rolloutStepBytecodePush, Status: rolloutStatusInProgress,
			CanarySessions: canary, Succeeded: []string{}, ProbeFailures: 0,
			MaxFailures: maxFailures, ProbeTimeoutSec: probeTimeoutSec, DrainTimeoutSec: drainTimeoutSec,
			OperatorID: operator, TraceID: traceID, CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
			DeadlineAt: now.Add(time.Duration(probeTimeoutSec) * time.Second).UnixMilli(),
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO shaping_rollouts (`+shapingRolloutColumns+`)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.RolloutID, row.ListenerID, row.ProfileID, row.Version, row.baselineJSON(), row.Step, row.Status,
			mustJSONList(row.CanarySessions), mustJSONList(row.Succeeded), row.ProbeFailures, row.MaxFailures,
			row.ProbeTimeoutSec, row.DrainTimeoutSec, row.LastError, row.Reason, row.OperatorID, row.TraceID,
			row.CreatedAt, row.UpdatedAt, row.DeadlineAt, row.CompletedAt, row.DrainUntil, row.DrainedAt); err != nil {
			return err
		}
		for _, sessionID := range canary {
			dir := &pb.ShapingProfileDirective{
				RolloutId: row.RolloutID, Action: "STAGE", ListenerId: listenerID,
				ProfileId: profileID, Version: version, SpecJson: storedSpec,
				GateKey: append([]byte(nil), gateKey...), ProbeTimeoutMs: probeTimeoutSec * 1000,
				MaxFailures: maxFailures,
			}
			if err := enqueueRolloutDirectiveTx(ctx, tx, sessionID, "SHAPING_STAGE", row.RolloutID, dir, now); err != nil {
				return err
			}
		}
		if err := s.appendRolloutEvent(ctx, tx, row, operator, "profile.rollout.start", "profile.rollout.started", traceID,
			map[string]any{"canary_sessions": canary, "baseline": row.baselineJSON()}, now); err != nil {
			return err
		}
		push = true
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if push {
		s.pushEdges()
	}
	return row.toProto(), nil
}

func resolveCanarySessionsTx(ctx context.Context, tx *sql.Tx, listenerID string, explicit []string) ([]string, error) {
	if len(explicit) > 0 {
		seen := map[string]bool{}
		var out []string
		for _, raw := range explicit {
			sessionID := strings.TrimSpace(raw)
			if sessionID == "" || seen[sessionID] {
				continue
			}
			seen[sessionID] = true
			var sessionListener, state string
			var revoked int
			err := tx.QueryRowContext(ctx, `SELECT listener_id, state, revoked FROM sessions WHERE session_id = ?`, sessionID).
				Scan(&sessionListener, &state, &revoked)
			if errors.Is(err, sql.ErrNoRows) {
				return nil, status.Errorf(codes.NotFound, "canary session %s not found", sessionID)
			}
			if err != nil {
				return nil, err
			}
			if sessionListener != listenerID {
				return nil, status.Errorf(codes.FailedPrecondition, "canary session %s does not belong to listener %s", sessionID, listenerID)
			}
			if state == "CLOSED" || revoked != 0 {
				return nil, status.Errorf(codes.FailedPrecondition, "canary session %s is closed or revoked", sessionID)
			}
			out = append(out, sessionID)
			if len(out) >= rolloutMaxCanarySessions {
				break
			}
		}
		if len(out) == 0 {
			return nil, status.Error(codes.InvalidArgument, "no usable canary sessions")
		}
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, `
SELECT session_id FROM sessions
WHERE listener_id = ? AND state = 'ONLINE' AND revoked = 0
ORDER BY last_seen_at DESC LIMIT ?`, listenerID, rolloutAutoSelectedSessions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "no online sessions on listener for canary; pass canary_session_ids explicitly")
	}
	return out, nil
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func addUnique(list []string, value string) []string {
	if containsString(list, value) {
		return list
	}
	return append(list, value)
}

func allSessionsSucceeded(canary, succeeded []string) bool {
	if len(canary) == 0 {
		return false
	}
	for _, sessionID := range canary {
		if !containsString(succeeded, sessionID) {
			return false
		}
	}
	return true
}

func (s *shapingRolloutService) saveRowTx(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow) error {
	_, err := tx.ExecContext(ctx, `
UPDATE shaping_rollouts SET
  baseline_json = ?, step = ?, status = ?, canary_sessions_json = ?, succeeded_sessions_json = ?,
  probe_failures = ?, max_failures = ?, probe_timeout_sec = ?, drain_timeout_sec = ?,
  last_error = ?, reason = ?, operator_id = ?, trace_id = ?,
  created_at = ?, updated_at = ?, deadline_at = ?, completed_at = ?, drain_until = ?, drained_at = ?
WHERE rollout_id = ?`,
		row.baselineJSON(), row.Step, row.Status, mustJSONList(row.CanarySessions), mustJSONList(row.Succeeded),
		row.ProbeFailures, row.MaxFailures, row.ProbeTimeoutSec, row.DrainTimeoutSec,
		row.LastError, row.Reason, row.OperatorID, row.TraceID,
		row.CreatedAt, row.UpdatedAt, row.DeadlineAt, row.CompletedAt, row.DrainUntil, row.DrainedAt,
		row.RolloutID)
	return err
}

func (s *shapingRolloutService) candidateSpecTx(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow) (string, []byte, error) {
	var spec string
	err := tx.QueryRowContext(ctx, `
SELECT spec_json FROM shaping_profiles WHERE profile_id = ? AND version = ? AND listener_id = ?`,
		row.ProfileID, row.Version, row.ListenerID).Scan(&spec)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, status.Errorf(codes.FailedPrecondition, "candidate profile %s@%d no longer exists", row.ProfileID, row.Version)
	}
	if err != nil {
		return "", nil, err
	}
	var gateKey []byte
	if err := tx.QueryRowContext(ctx, `SELECT edge_gate_key FROM listeners WHERE listener_id = ?`, row.ListenerID).Scan(&gateKey); err != nil {
		return "", nil, err
	}
	return spec, gateKey, nil
}

func (s *shapingRolloutService) commitTx(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow, operator, reason, detail string, now time.Time) error {
	spec, gateKey, err := s.candidateSpecTx(ctx, tx, row)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE shaping_profiles SET active = 1, updated_at = ? WHERE profile_id = ? AND version = ? AND listener_id = ?`,
		now.UnixMilli(), row.ProfileID, row.Version, row.ListenerID); err != nil {
		return err
	}
	row.Step = rolloutStepCommitted
	row.Status = rolloutStatusCommitted
	row.CompletedAt = now.UnixMilli()
	row.UpdatedAt = now.UnixMilli()
	row.Reason = reason
	if row.Reason == "" {
		row.Reason = "committed"
	}
	row.LastError = detail
	if len(row.Baseline) == 0 {
		row.DrainedAt = now.UnixMilli()
		row.DrainUntil = 0
	} else {
		row.DrainUntil = now.Add(time.Duration(row.DrainTimeoutSec) * time.Second).UnixMilli()
	}
	if err := s.saveRowTx(ctx, tx, row); err != nil {
		return err
	}
	for _, sessionID := range row.CanarySessions {
		dir := &pb.ShapingProfileDirective{
			RolloutId: row.RolloutID, Action: "COMMIT", ListenerId: row.ListenerID,
			ProfileId: row.ProfileID, Version: row.Version, SpecJson: spec,
			GateKey: append([]byte(nil), gateKey...), MaxFailures: row.MaxFailures,
		}
		if err := enqueueRolloutDirectiveTx(ctx, tx, sessionID, "SHAPING_COMMIT", row.RolloutID, dir, now); err != nil {
			return err
		}
	}
	return s.appendRolloutEvent(ctx, tx, row, operator, "profile.rollout.committed", "profile.rollout.committed", row.TraceID,
		map[string]any{"drain_until_ms": row.DrainUntil}, now)
}

func (s *shapingRolloutService) rollbackTx(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow, operator, reason, lastError string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `
UPDATE shaping_profiles SET active = 0, updated_at = ? WHERE profile_id = ? AND version = ? AND listener_id = ?`,
		now.UnixMilli(), row.ProfileID, row.Version, row.ListenerID); err != nil {
		return err
	}
	for _, ref := range row.Baseline {
		if _, err := tx.ExecContext(ctx, `
UPDATE shaping_profiles SET active = 1, updated_at = ? WHERE profile_id = ? AND version = ? AND listener_id = ?`,
			now.UnixMilli(), ref.ProfileID, ref.Version, row.ListenerID); err != nil {
			return err
		}
	}
	row.Step = rolloutStepRolledBack
	row.Status = rolloutStatusRolledBack
	row.CompletedAt = now.UnixMilli()
	row.UpdatedAt = now.UnixMilli()
	row.Reason = reason
	if row.Reason == "" {
		row.Reason = "rolled_back"
	}
	row.LastError = lastError
	if err := s.saveRowTx(ctx, tx, row); err != nil {
		return err
	}
	for _, sessionID := range row.CanarySessions {
		dir := &pb.ShapingProfileDirective{
			RolloutId: row.RolloutID, Action: "ROLLBACK", ListenerId: row.ListenerID,
			ProfileId: row.ProfileID, Version: row.Version, MaxFailures: row.MaxFailures,
		}
		if err := enqueueRolloutDirectiveTx(ctx, tx, sessionID, "SHAPING_ROLLBACK", row.RolloutID, dir, now); err != nil {
			return err
		}
	}
	return s.appendRolloutEvent(ctx, tx, row, operator, "profile.rollout.rolled_back", "profile.rollout.rolled_back", row.TraceID,
		map[string]any{"baseline": row.baselineJSON()}, now)
}

func formatProbeError(res *pb.ShapingProbeResult) string {
	code := strings.TrimSpace(res.GetErrorCode())
	if code == "" {
		code = "E_PROFILE_BLOCKED"
	}
	msg := strings.TrimSpace(res.GetError())
	if msg == "" && res.GetHttpStatus() != 0 {
		msg = fmt.Sprintf("http status %d", res.GetHttpStatus())
	}
	if msg == "" {
		msg = "shaping profile probe failed"
	}
	if res.GetHttpStatus() != 0 && !strings.Contains(msg, fmt.Sprint(res.GetHttpStatus())) {
		return fmt.Sprintf("%s: %s (http_status=%d)", code, msg, res.GetHttpStatus())
	}
	return fmt.Sprintf("%s: %s", code, msg)
}

// HandleProbeResult consumes an in-band ShapingProbeResult reported by a
// canary Workhorse. Successful probes advance the canary set and auto-commit
// once every target succeeded; failures increment the counter and auto-roll
// back at max_failures.
func (s *shapingRolloutService) HandleProbeResult(ctx context.Context, sessionID string, res *pb.ShapingProbeResult) error {
	if res == nil || strings.TrimSpace(res.GetRolloutId()) == "" {
		return nil
	}
	s.mu.Lock()
	var push bool
	now := s.currentTime()
	err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		row, err := loadShapingRollout(ctx, tx, res.GetRolloutId())
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if row.Status != rolloutStatusInProgress {
			return nil
		}
		if res.GetProfileId() != "" && (res.GetProfileId() != row.ProfileID || res.GetVersion() != row.Version) {
			return nil
		}
		if !containsString(row.CanarySessions, sessionID) {
			return nil
		}
		if row.Step == rolloutStepBytecodePush {
			row.Step = rolloutStepCanaryProbe
		}
		row.UpdatedAt = now.UnixMilli()
		if res.GetOk() {
			before := len(row.Succeeded)
			row.Succeeded = addUnique(row.Succeeded, sessionID)
			row.LastError = ""
			if err := s.appendRolloutEvent(ctx, tx, row, "SYSTEM", "profile.rollout.probe_ok", "profile.rollout.probe_ok",
				row.TraceID, map[string]any{"session_id": sessionID, "attempts": res.GetAttempts()}, now); err != nil {
				return err
			}
			if len(row.Succeeded) > before && allSessionsSucceeded(row.CanarySessions, row.Succeeded) {
				if err := s.commitTx(ctx, tx, row, "SYSTEM", "all_canary_probes_passed", "", now); err != nil {
					return err
				}
				push = true
				return nil
			}
			return s.saveRowTx(ctx, tx, row)
		}
		row.ProbeFailures++
		row.LastError = formatProbeError(res)
		if err := s.appendRolloutEvent(ctx, tx, row, "SYSTEM", "profile.rollout.probe_failed", "profile.rollout.probe_failed",
			row.TraceID, map[string]any{
				"session_id": sessionID, "error_code": res.GetErrorCode(), "http_status": res.GetHttpStatus(),
				"attempts": res.GetAttempts(), "probe_failures": row.ProbeFailures,
			}, now); err != nil {
			return err
		}
		code := strings.TrimSpace(res.GetErrorCode())
		immediate := code == "E_PROFILE_INVALID" || code == "E_PROFILE_UNSUPPORTED"
		if immediate || row.ProbeFailures >= row.MaxFailures {
			reason := "probe_failed"
			if immediate {
				reason = "probe_rejected"
			}
			if err := s.rollbackTx(ctx, tx, row, "SYSTEM", reason, row.LastError, now); err != nil {
				return err
			}
			push = true
			return nil
		}
		return s.saveRowTx(ctx, tx, row)
	})
	s.mu.Unlock()
	if err == nil && push {
		s.pushEdges()
	}
	return err
}

// ManualCommit commits an in-progress rollout early (operator override).
func (s *shapingRolloutService) ManualCommit(ctx context.Context, operator, rolloutID, reason string) (*pb.ShapingRollout, error) {
	s.mu.Lock()
	var row *shapingRolloutRow
	var push bool
	now := s.currentTime()
	err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		r, err := loadShapingRollout(ctx, tx, rolloutID)
		if errors.Is(err, sql.ErrNoRows) {
			return status.Error(codes.NotFound, "shaping rollout not found")
		}
		if err != nil {
			return err
		}
		switch r.Status {
		case rolloutStatusCommitted:
			row = r
			return nil
		case rolloutStatusRolledBack:
			return status.Error(codes.FailedPrecondition, "shaping rollout already rolled back")
		}
		if strings.TrimSpace(reason) == "" {
			reason = "manual_commit"
		}
		if err := s.commitTx(ctx, tx, r, operator, reason, "", now); err != nil {
			return err
		}
		row = r
		push = true
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if push {
		s.pushEdges()
	}
	return row.toProto(), nil
}

// ManualRollback rolls back an in-progress rollout (operator abort).
func (s *shapingRolloutService) ManualRollback(ctx context.Context, operator, rolloutID, reason string) (*pb.ShapingRollout, error) {
	s.mu.Lock()
	var row *shapingRolloutRow
	var push bool
	now := s.currentTime()
	err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		r, err := loadShapingRollout(ctx, tx, rolloutID)
		if errors.Is(err, sql.ErrNoRows) {
			return status.Error(codes.NotFound, "shaping rollout not found")
		}
		if err != nil {
			return err
		}
		switch r.Status {
		case rolloutStatusRolledBack:
			row = r
			return nil
		case rolloutStatusCommitted:
			return status.Error(codes.FailedPrecondition, "shaping rollout already committed; publish and disable profiles manually instead")
		}
		if strings.TrimSpace(reason) == "" {
			reason = "manual_rollback"
		}
		if err := s.rollbackTx(ctx, tx, r, operator, reason, "", now); err != nil {
			return err
		}
		row = r
		push = true
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if push {
		s.pushEdges()
	}
	return row.toProto(), nil
}

func (s *shapingRolloutService) Get(ctx context.Context, rolloutID string) (*pb.ShapingRollout, error) {
	row, err := loadShapingRollout(ctx, s.app.store.DB(), rolloutID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "shaping rollout not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return row.toProto(), nil
}

func (s *shapingRolloutService) List(ctx context.Context, listenerID string, limit uint32) ([]*pb.ShapingRollout, error) {
	if limit == 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT ` + shapingRolloutColumns + ` FROM shaping_rollouts`
	args := []any{}
	if strings.TrimSpace(listenerID) != "" {
		query += ` WHERE listener_id = ?`
		args = append(args, strings.TrimSpace(listenerID))
	}
	query += ` ORDER BY created_at DESC, rollout_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.app.store.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	var out []*pb.ShapingRollout
	for rows.Next() {
		row, err := scanShapingRollout(rows)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		out = append(out, row.toProto())
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return out, nil
}

// Tick advances time-driven transitions: STAGE delivery -> CANARY_PROBE,
// probe deadline -> auto rollback, and baseline drain after commit.
func (s *shapingRolloutService) Tick(ctx context.Context) error {
	s.mu.Lock()
	var push bool
	now := s.currentTime()
	// Cheap read-side prescan: avoid opening a write transaction every tick
	// when there is no rollout needing time-driven progression.
	var pending int
	if err := s.app.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM shaping_rollouts
WHERE status = ? OR (status = ? AND drained_at = 0 AND drain_until > 0 AND drain_until <= ?)`,
		rolloutStatusInProgress, rolloutStatusCommitted, now.UnixMilli()).Scan(&pending); err != nil || pending == 0 {
		s.mu.Unlock()
		return nil
	}
	err := s.app.store.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
SELECT `+shapingRolloutColumns+` FROM shaping_rollouts
WHERE status = ? OR (status = ? AND drained_at = 0 AND drain_until > 0 AND drain_until <= ?)`,
			rolloutStatusInProgress, rolloutStatusCommitted, now.UnixMilli())
		if err != nil {
			return err
		}
		var active []*shapingRolloutRow
		for rows.Next() {
			row, err := scanShapingRollout(rows)
			if err != nil {
				rows.Close()
				return err
			}
			active = append(active, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, row := range active {
			row.UpdatedAt = now.UnixMilli()
			if row.Status == rolloutStatusCommitted {
				if err := s.drainTx(ctx, tx, row, now); err != nil {
					return err
				}
				push = true
				continue
			}
			if row.Status != rolloutStatusInProgress {
				continue
			}
			if row.DeadlineAt > 0 && now.UnixMilli() >= row.DeadlineAt {
				if err := s.rollbackTx(ctx, tx, row, "SYSTEM", "probe_timeout",
					"E_PROFILE_PROBE_TIMEOUT: probe deadline exceeded before all canary sessions confirmed", now); err != nil {
					return err
				}
				push = true
				continue
			}
			if row.Step == rolloutStepBytecodePush {
				var total, sent int
				if err := tx.QueryRowContext(ctx, `
SELECT COUNT(1), COALESCE(SUM(CASE WHEN sent_at > 0 THEN 1 ELSE 0 END), 0)
FROM control_outbox WHERE kind = 'SHAPING_STAGE' AND task_id = ?`, row.RolloutID).Scan(&total, &sent); err != nil {
					return err
				}
				if total > 0 && sent >= total {
					row.Step = rolloutStepCanaryProbe
					if err := s.saveRowTx(ctx, tx, row); err != nil {
						return err
					}
					if err := s.appendRolloutEvent(ctx, tx, row, "SYSTEM", "profile.rollout.stage_delivered",
						"profile.rollout.stage_delivered", row.TraceID,
						map[string]any{"canary_sessions": row.CanarySessions}, now); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if push {
		s.pushEdges()
	}
	return nil
}

func (s *shapingRolloutService) drainTx(ctx context.Context, tx *sql.Tx, row *shapingRolloutRow, now time.Time) error {
	for _, ref := range row.Baseline {
		if ref.ProfileID == row.ProfileID && ref.Version == row.Version {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE shaping_profiles SET active = 0, updated_at = ?
WHERE listener_id = ? AND profile_id = ? AND version = ?`,
			now.UnixMilli(), row.ListenerID, ref.ProfileID, ref.Version); err != nil {
			return err
		}
	}
	row.DrainedAt = now.UnixMilli()
	row.UpdatedAt = now.UnixMilli()
	if err := s.saveRowTx(ctx, tx, row); err != nil {
		return err
	}
	return s.appendRolloutEvent(ctx, tx, row, "SYSTEM", "profile.rollout.drained", "profile.rollout.drained", row.TraceID,
		map[string]any{"baseline": row.baselineJSON()}, now)
}

// runShapingRolloutWorker advances rollouts on a short cadence until ctx is
// cancelled. done is closed when the loop exits.
func runShapingRolloutWorker(ctx context.Context, svc *shapingRolloutService, done chan struct{}) {
	defer close(done)
	if svc == nil {
		return
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := svc.Tick(ctx); err != nil && !errors.Is(err, store.ErrClosed) && ctx.Err() == nil {
				svc.app.logger.Warn("shaping rollout tick failed", "err", err)
			}
		}
	}
}
