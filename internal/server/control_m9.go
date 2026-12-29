package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

var (
	errHeartbeatSessionNotFound = errors.New("session not found")
	errHeartbeatSessionClosed   = errors.New("session closed")
)

// SetSessionHeartbeatPolicy stores a per-session heartbeat override and work
// window. sleep_sec == 0 clears the override: the stored override fields are
// zeroed while the generation still advances, so the gateway sends a
// HeartbeatPolicy with sleep_sec = 0 and the implant reverts to its
// compiled-in sleep/jitter with no work window.
func (c *ControlServer) SetSessionHeartbeatPolicy(ctx context.Context, req *pb.SetSessionHeartbeatPolicyRequest) (*pb.SetSessionHeartbeatPolicyResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	sessionID := strings.TrimSpace(req.GetSessionId())
	if sessionID == "" {
		return nil, status.Error(codes.InvalidArgument, "session_id required")
	}
	if err := c.requireSessionAccess(ctx, sessionID); err != nil {
		return nil, err
	}
	sleepSec := req.GetSleepSec()
	jitterPct := req.GetJitterPct()
	workWindow := strings.TrimSpace(req.GetWorkWindow())
	longTailPct := req.GetLongTailPct()
	clearing := sleepSec == 0
	if clearing {
		if jitterPct != 0 || workWindow != "" || longTailPct != 0 {
			return nil, status.Error(codes.InvalidArgument,
				"sleep_sec=0 clears the override; leave jitter_pct, work_window and long_tail_pct empty")
		}
	} else {
		if sleepSec > hbpolicy.MaxSleepSec {
			return nil, status.Errorf(codes.InvalidArgument,
				"sleep_sec must be between 1 and %d (0 clears the override)", hbpolicy.MaxSleepSec)
		}
		if jitterPct > hbpolicy.MaxJitterPct {
			return nil, status.Errorf(codes.InvalidArgument, "jitter_pct must be between 0 and %d", hbpolicy.MaxJitterPct)
		}
		if longTailPct > hbpolicy.MaxLongTailPct {
			return nil, status.Errorf(codes.InvalidArgument, "long_tail_pct must be between 0 and %d", hbpolicy.MaxLongTailPct)
		}
		win, err := hbpolicy.ParseWindow(workWindow)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid work_window: %v", err)
		}
		if win != nil {
			workWindow = win.String()
		}
	}

	now := c.now()
	traceID := id.New()
	var (
		effSleep, effJitter, effTail uint32
		generation                   uint32
		effWindow                    string
	)
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var state string
		var repSleep, repJitter, hbSleep, hbJitter, hbGen uint32
		var hbWindow string
		err := tx.QueryRowContext(ctx, `
SELECT state, sleep_sec, jitter_pct, hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation
FROM sessions WHERE session_id = ?`, sessionID).
			Scan(&state, &repSleep, &repJitter, &hbSleep, &hbJitter, &hbWindow, &hbGen)
		if errors.Is(err, sql.ErrNoRows) {
			return errHeartbeatSessionNotFound
		}
		if err != nil {
			return err
		}
		if state == "CLOSED" {
			return errHeartbeatSessionClosed
		}
		generation = hbGen + 1
		if clearing {
			if _, err := tx.ExecContext(ctx, `
UPDATE sessions SET hb_sleep_sec = 0, hb_jitter_pct = 0, hb_work_window = '', hb_long_tail_pct = 0, hb_generation = ?
WHERE session_id = ?`, generation, sessionID); err != nil {
				return err
			}
			effSleep, effJitter, effWindow, effTail = repSleep, repJitter, "", 0
		} else {
			if _, err := tx.ExecContext(ctx, `
UPDATE sessions SET hb_sleep_sec = ?, hb_jitter_pct = ?, hb_work_window = ?, hb_long_tail_pct = ?, hb_generation = ?
WHERE session_id = ?`, sleepSec, jitterPct, workWindow, longTailPct, generation, sessionID); err != nil {
				return err
			}
			effSleep, effJitter, effWindow, effTail = sleepSec, jitterPct, workWindow, longTailPct
		}
		detail, _ := json.Marshal(map[string]any{
			"session_id": sessionID, "sleep_sec": effSleep, "jitter_pct": effJitter,
			"work_window": effWindow, "long_tail_pct": effTail, "generation": generation, "cleared": clearing,
		})
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", operator, "session.heartbeat_policy",
			"session", sessionID, detail, now.UnixMilli()); err != nil {
			return err
		}
		_, err = store.AppendOutbox(ctx, tx, "session.heartbeat_policy", "session", sessionID, traceID, detail, now.UnixMilli())
		return err
	})
	if errors.Is(err, errHeartbeatSessionNotFound) {
		return nil, status.Errorf(codes.NotFound, "session %q not found", sessionID)
	}
	if errors.Is(err, errHeartbeatSessionClosed) {
		return nil, status.Errorf(codes.FailedPrecondition, "session %q is closed", sessionID)
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.SetSessionHeartbeatPolicyResponse{
		SessionId: sessionID, SleepSec: effSleep, JitterPct: effJitter,
		WorkWindow: effWindow, Generation: generation, LongTailPct: effTail,
	}, nil
}
