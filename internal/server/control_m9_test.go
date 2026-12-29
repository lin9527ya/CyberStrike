package server

import (
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
)

func TestSetSessionHeartbeatPolicyLongTail(t *testing.T) {
	env := newWebTestEnv(t)
	ctx := crudAuthContext(t, env)
	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, state, sleep_sec, jitter_pct, last_seen_at, created_at)
VALUES ('sess-tail', 'ent-tail', 'imp-tail', 'vrf-lab', 'ONLINE', 5, 10, ?, ?)`, now, now); err != nil {
		t.Fatal(err)
	}
	cs := NewControlServer(env.app)

	set, err := cs.SetSessionHeartbeatPolicy(ctx, &pb.SetSessionHeartbeatPolicyRequest{
		SessionId: "sess-tail", SleepSec: 30, JitterPct: 10, WorkWindow: "* 00:00-24:00 UTC", LongTailPct: 150,
	})
	if err != nil {
		t.Fatalf("set long tail: %v", err)
	}
	if set.GetSleepSec() != 30 || set.GetJitterPct() != 10 || set.GetLongTailPct() != 150 ||
		set.GetWorkWindow() != "* 00:00-24:00 UTC" || set.GetGeneration() != 1 {
		t.Fatalf("set response = %+v", set)
	}
	var tail, gen uint32
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT hb_long_tail_pct, hb_generation FROM sessions WHERE session_id = 'sess-tail'`).Scan(&tail, &gen); err != nil {
		t.Fatal(err)
	}
	if tail != 150 || gen != 1 {
		t.Fatalf("stored tail=%d gen=%d, want 150/1", tail, gen)
	}

	_, err = cs.SetSessionHeartbeatPolicy(ctx, &pb.SetSessionHeartbeatPolicyRequest{
		SessionId: "sess-tail", SleepSec: 30, LongTailPct: hbpolicy.MaxLongTailPct + 1,
	})
	mustStatus(t, err, codes.InvalidArgument, "long_tail_pct")

	// A clearing request must not carry a long tail.
	_, err = cs.SetSessionHeartbeatPolicy(ctx, &pb.SetSessionHeartbeatPolicyRequest{
		SessionId: "sess-tail", LongTailPct: 10,
	})
	mustStatus(t, err, codes.InvalidArgument, "long_tail_pct")

	cleared, err := cs.SetSessionHeartbeatPolicy(ctx, &pb.SetSessionHeartbeatPolicyRequest{SessionId: "sess-tail"})
	if err != nil {
		t.Fatalf("clear: %v", err)
	}
	if cleared.GetSleepSec() != 5 || cleared.GetJitterPct() != 10 || cleared.GetLongTailPct() != 0 ||
		cleared.GetWorkWindow() != "" || cleared.GetGeneration() != 2 {
		t.Fatalf("clear response = %+v", cleared)
	}
	if err := env.app.store.DB().QueryRowContext(ctx,
		`SELECT hb_long_tail_pct, hb_generation FROM sessions WHERE session_id = 'sess-tail'`).Scan(&tail, &gen); err != nil {
		t.Fatal(err)
	}
	if tail != 0 || gen != 2 {
		t.Fatalf("stored after clear tail=%d gen=%d, want 0/2", tail, gen)
	}
}
