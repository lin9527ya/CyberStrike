package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const rolloutTestSpecV1 = `{"hosts":["cdn.example.test"],"paths":["/api/v1/telemetry"]}`
const rolloutTestSpecV2 = `{"hosts":["cdn.example.test"],"paths":["/api/v2/telemetry"],"chaff":{"min_bytes":16,"max_bytes":32}}`

func seedRolloutListener(t *testing.T, env *webTestEnv, listenerID, vrf string) {
	t.Helper()
	ctx := context.Background()
	gateKey := make([]byte, 32)
	for i := range gateKey {
		gateKey[i] = byte(i + 1)
	}
	now := time.Now().UTC().UnixMilli()
	err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, edge_gate_key, endpoint_generation, created_at, updated_at)
VALUES (?, ?, 'HTTP', 'http://127.0.0.1:1', ?, '["127.0.0.0/8"]', 'ACTIVE', ?, 1, ?, ?)`,
			listenerID, listenerID, vrf, gateKey, now, now)
		return err
	})
	if err != nil {
		t.Fatalf("seed listener: %v", err)
	}
}

func seedRolloutSession(t *testing.T, env *webTestEnv, sessionID, listenerID, vrf, state string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().UnixMilli()
	err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO sessions (session_id, entity_id, implant_uuid, vrf_id, listener_id, state, last_seen_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sessionID, "entity-"+sessionID, "implant-"+sessionID, vrf, listenerID, state, now, now)
		return err
	})
	if err != nil {
		t.Fatalf("seed session: %v", err)
	}
}

func rolloutDirectives(t *testing.T, env *webTestEnv, kind, rolloutID string) []*pb.ShapingProfileDirective {
	t.Helper()
	rows, err := env.app.store.DB().Query(`
SELECT payload_blob FROM control_outbox WHERE kind = ? AND task_id = ? ORDER BY queue_id`, kind, rolloutID)
	if err != nil {
		t.Fatalf("query control_outbox: %v", err)
	}
	defer rows.Close()
	var out []*pb.ShapingProfileDirective
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var cm pb.ControlMessage
		if err := proto.Unmarshal(raw, &cm); err != nil {
			t.Fatalf("unmarshal directive: %v", err)
		}
		dir := cm.GetShapingDirective()
		if dir == nil {
			t.Fatalf("control_outbox payload is not a shaping directive: %+v", &cm)
		}
		out = append(out, dir)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func rolloutAuditCount(t *testing.T, env *webTestEnv, action string) int {
	t.Helper()
	var n int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func rolloutOutboxCount(t *testing.T, env *webTestEnv, topic string) int {
	t.Helper()
	var n int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM outbox WHERE topic = ?`, topic).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func rolloutProfileActive(t *testing.T, env *webTestEnv, profileID string, version uint32) bool {
	t.Helper()
	var active int
	err := env.app.store.DB().QueryRow(`SELECT active FROM shaping_profiles WHERE profile_id = ? AND version = ?`,
		profileID, version).Scan(&active)
	if err != nil {
		t.Fatalf("read shaping_profiles %s@%d: %v", profileID, version, err)
	}
	return active != 0
}

func rolloutPublishedSpecs(t *testing.T, env *webTestEnv) map[string]string {
	t.Helper()
	hub := newEdgeHub(env.app)
	profiles, err := hub.loadActiveProfiles(context.Background())
	if err != nil {
		t.Fatalf("load active profiles: %v", err)
	}
	out := map[string]string{}
	for _, p := range profiles {
		out[p.GetProfileId()+"@"+itoaUint(p.GetVersion())] = p.GetSpecJson()
	}
	return out
}

func itoaUint(v uint32) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestShapingRolloutCommitDrainAndEdgeDualMount(t *testing.T) {
	env := newWebTestEnv(t)
	env.app.edgeHub = newEdgeHub(env.app)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	seedRolloutListener(t, env, "listener-1", "vrf-rollout")
	seedRolloutSession(t, env, "sess-1", "listener-1", "vrf-rollout", "ONLINE")

	if _, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 1, SpecJson: rolloutTestSpecV1, Active: true,
	}); err != nil {
		t.Fatalf("publish baseline: %v", err)
	}
	started, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, SpecJson: rolloutTestSpecV2,
		CanarySessionIds: []string{"sess-1"}, MaxFailures: 2, ProbeTimeoutSec: 60, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start rollout: %v", err)
	}
	rollout := started.GetRollout()
	if rollout.GetStep() != rolloutStepBytecodePush || rollout.GetStatus() != rolloutStatusInProgress {
		t.Fatalf("initial rollout step=%q status=%q", rollout.GetStep(), rollout.GetStatus())
	}
	if len(rollout.GetBaselineRefs()) != 1 || rollout.GetBaselineRefs()[0] != "p1@1" {
		t.Fatalf("baseline refs = %v", rollout.GetBaselineRefs())
	}
	if len(rollout.GetCanarySessionIds()) != 1 || rollout.GetCanarySessionIds()[0] != "sess-1" {
		t.Fatalf("canary sessions = %v", rollout.GetCanarySessionIds())
	}
	if rollout.GetDeadlineAt() == nil || rollout.GetTraceId() == "" {
		t.Fatalf("rollout missing deadline/trace: %+v", rollout)
	}

	// Step 1 dual mount: both baseline and candidate are active and pushed.
	if !rolloutProfileActive(t, env, "p1", 1) || !rolloutProfileActive(t, env, "p1", 2) {
		t.Fatal("expected baseline and candidate active after start (edge dual mount)")
	}
	if active := rolloutPublishedSpecs(t, env); len(active) != 2 {
		t.Fatalf("edge active profiles = %v, want 2 (dual mount)", active)
	}

	// Step 2: STAGE directive queued with full candidate material.
	stages := rolloutDirectives(t, env, "SHAPING_STAGE", rollout.GetRolloutId())
	if len(stages) != 1 {
		t.Fatalf("stage directives = %d, want 1", len(stages))
	}
	dir := stages[0]
	if dir.GetAction() != "STAGE" || dir.GetProfileId() != "p1" || dir.GetVersion() != 2 ||
		len(dir.GetGateKey()) != 32 || dir.GetListenerId() != "listener-1" ||
		dir.GetMaxFailures() != 2 || dir.GetProbeTimeoutMs() != 60000 || dir.GetSpecJson() == "" {
		t.Fatalf("stage directive = %+v", dir)
	}
	if strings.Contains(dir.GetSpecJson(), "hosts") == false {
		t.Fatalf("stage directive missing normalized spec: %q", dir.GetSpecJson())
	}

	// Only one active rollout per listener.
	_, err = cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 3, SpecJson: rolloutTestSpecV2,
		CanarySessionIds: []string{"sess-1"},
	})
	mustStatus(t, err, codes.FailedPrecondition, "already in progress")

	// Stage delivered -> CANARY_PROBE.
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE control_outbox SET sent_at = ? WHERE kind = 'SHAPING_STAGE' AND task_id = ?`,
			time.Now().UnixMilli(), rollout.GetRolloutId())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	svc := env.app.shapingRollouts()
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("tick: %v", err)
	}
	got, err := cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rollout.GetRolloutId()})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetRollout().GetStep() != rolloutStepCanaryProbe {
		t.Fatalf("step after stage delivery = %q, want CANARY_PROBE", got.GetRollout().GetStep())
	}

	// Step 3 probe success auto-commits and enqueues COMMIT.
	if err := svc.HandleProbeResult(ctx, "sess-1", &pb.ShapingProbeResult{
		RolloutId: rollout.GetRolloutId(), ProfileId: "p1", Version: 2, Ok: true, Attempts: 1,
	}); err != nil {
		t.Fatalf("handle probe ok: %v", err)
	}
	got, err = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rollout.GetRolloutId()})
	if err != nil {
		t.Fatal(err)
	}
	committed := got.GetRollout()
	if committed.GetStatus() != rolloutStatusCommitted || committed.GetStep() != rolloutStepCommitted ||
		committed.GetReason() != "all_canary_probes_passed" || committed.GetDrained() {
		t.Fatalf("committed rollout = %+v", committed)
	}
	if committed.GetDrainUntil() == nil || committed.GetCompletedAt() == nil {
		t.Fatalf("committed rollout missing drain/completed timestamps: %+v", committed)
	}
	if !rolloutProfileActive(t, env, "p1", 1) || !rolloutProfileActive(t, env, "p1", 2) {
		t.Fatal("baseline should remain active during drain grace period")
	}
	commits := rolloutDirectives(t, env, "SHAPING_COMMIT", rollout.GetRolloutId())
	if len(commits) != 1 || commits[0].GetAction() != "COMMIT" || len(commits[0].GetGateKey()) != 32 {
		t.Fatalf("commit directives = %+v", commits)
	}
	if rolloutAuditCount(t, env, "profile.rollout.probe_ok") != 1 ||
		rolloutAuditCount(t, env, "profile.rollout.committed") != 1 ||
		rolloutOutboxCount(t, env, "profile.rollout.committed") != 1 {
		t.Fatal("missing probe_ok/committed audit or outbox records")
	}

	// Step 4 drain: after grace the baseline is deactivated and edges unload it.
	// Advance the service clock past drain_until without sleeping a second.
	base := time.Now().UTC()
	svc.now = func() time.Time { return base.Add(time.Minute) }
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("drain tick: %v", err)
	}
	got, err = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rollout.GetRolloutId()})
	if err != nil {
		t.Fatal(err)
	}
	if !got.GetRollout().GetDrained() {
		t.Fatalf("rollout not drained after grace: %+v", got.GetRollout())
	}
	if rolloutProfileActive(t, env, "p1", 1) || !rolloutProfileActive(t, env, "p1", 2) {
		t.Fatal("baseline still active after drain or candidate inactive")
	}
	if active := rolloutPublishedSpecs(t, env); len(active) != 1 {
		t.Fatalf("edge active profiles after drain = %v, want only candidate", active)
	}
	if rolloutAuditCount(t, env, "profile.rollout.drained") != 1 ||
		rolloutOutboxCount(t, env, "profile.rollout.drained") != 1 {
		t.Fatal("missing drained audit/outbox record")
	}
	if n := rolloutAuditCount(t, env, "profile.rollout.start"); n != 1 {
		t.Fatalf("start audit count = %d", n)
	}
	if n := rolloutOutboxCount(t, env, "profile.rollout.started"); n != 1 {
		t.Fatalf("started outbox count = %d", n)
	}
}

func TestShapingRolloutFailureAutoRollbackAndTimeout(t *testing.T) {
	env := newWebTestEnv(t)
	env.app.edgeHub = newEdgeHub(env.app)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	seedRolloutListener(t, env, "listener-1", "vrf-rollout")
	seedRolloutSession(t, env, "sess-1", "listener-1", "vrf-rollout", "ONLINE")
	seedRolloutSession(t, env, "sess-2", "listener-1", "vrf-rollout", "ONLINE")
	if _, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 1, SpecJson: rolloutTestSpecV1, Active: true,
	}); err != nil {
		t.Fatalf("publish baseline: %v", err)
	}
	base := time.Now().UTC()
	svc := env.app.shapingRollouts()
	svc.now = func() time.Time { return base }

	started, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, SpecJson: rolloutTestSpecV2,
		CanarySessionIds: []string{"sess-1", "sess-2"}, MaxFailures: 2, ProbeTimeoutSec: 60, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start rollout: %v", err)
	}
	rolloutID := started.GetRollout().GetRolloutId()
	if stages := rolloutDirectives(t, env, "SHAPING_STAGE", rolloutID); len(stages) != 2 {
		t.Fatalf("stage directives = %d, want 2", len(stages))
	}
	if err := env.app.store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE control_outbox SET sent_at = ? WHERE kind = 'SHAPING_STAGE' AND task_id = ?`,
			base.UnixMilli(), rolloutID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	// First canary succeeds, second reports a blocked edge/gateway response twice.
	if err := svc.HandleProbeResult(ctx, "sess-1", &pb.ShapingProbeResult{
		RolloutId: rolloutID, ProfileId: "p1", Version: 2, Ok: true, Attempts: 1,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rolloutID})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetRollout().GetStatus() != rolloutStatusInProgress || len(res.GetRollout().GetSucceededSessionIds()) != 1 {
		t.Fatalf("rollout after partial success = %+v", res.GetRollout())
	}
	failure := &pb.ShapingProbeResult{
		RolloutId: rolloutID, ProfileId: "p1", Version: 2, Ok: false,
		Error: "edge gate rejected", HttpStatus: 403, ErrorCode: "E_PROFILE_BLOCKED", Attempts: 1,
	}
	if err := svc.HandleProbeResult(ctx, "sess-2", failure); err != nil {
		t.Fatal(err)
	}
	res, _ = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rolloutID})
	if r := res.GetRollout(); r.GetStatus() != rolloutStatusInProgress || r.GetProbeFailures() != 1 ||
		!strings.Contains(r.GetLastError(), "E_PROFILE_BLOCKED") || !strings.Contains(r.GetLastError(), "403") {
		t.Fatalf("rollout after first failure = %+v", r)
	}
	failure.Attempts = 2
	if err := svc.HandleProbeResult(ctx, "sess-2", failure); err != nil {
		t.Fatal(err)
	}
	res, err = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rolloutID})
	if err != nil {
		t.Fatal(err)
	}
	rolled := res.GetRollout()
	if rolled.GetStatus() != rolloutStatusRolledBack || rolled.GetStep() != rolloutStepRolledBack ||
		rolled.GetReason() != "probe_failed" || rolled.GetProbeFailures() != 2 ||
		!strings.Contains(rolled.GetLastError(), "E_PROFILE_BLOCKED") {
		t.Fatalf("rolled back rollout = %+v", rolled)
	}
	if rolloutProfileActive(t, env, "p1", 2) || !rolloutProfileActive(t, env, "p1", 1) {
		t.Fatal("rollback did not deactivate candidate and restore baseline")
	}
	if active := rolloutPublishedSpecs(t, env); len(active) != 1 {
		t.Fatalf("edge active profiles after rollback = %v, want baseline only", active)
	}
	rollbacks := rolloutDirectives(t, env, "SHAPING_ROLLBACK", rolloutID)
	if len(rollbacks) != 2 || rollbacks[0].GetAction() != "ROLLBACK" {
		t.Fatalf("rollback directives = %+v", rollbacks)
	}
	if rolloutAuditCount(t, env, "profile.rollout.probe_failed") != 2 ||
		rolloutAuditCount(t, env, "profile.rollout.rolled_back") != 1 {
		t.Fatal("missing probe_failed/rolled_back audit records")
	}

	// Second rollout (reusing the existing inactive candidate row) times out.
	started2, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, CanarySessionIds: []string{"sess-1"},
		MaxFailures: 2, ProbeTimeoutSec: 10, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start rollout 2: %v", err)
	}
	rollout2 := started2.GetRollout().GetRolloutId()
	if !rolloutProfileActive(t, env, "p1", 2) {
		t.Fatal("reusing existing candidate row should reactivate it")
	}
	svc.now = func() time.Time { return base.Add(11 * time.Second) }
	if err := svc.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	res, err = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rollout2})
	if err != nil {
		t.Fatal(err)
	}
	if r := res.GetRollout(); r.GetStatus() != rolloutStatusRolledBack || r.GetReason() != "probe_timeout" ||
		!strings.Contains(r.GetLastError(), "E_PROFILE_PROBE_TIMEOUT") {
		t.Fatalf("timeout rollout = %+v", r)
	}
	if rolloutProfileActive(t, env, "p1", 2) || !rolloutProfileActive(t, env, "p1", 1) {
		t.Fatal("timeout rollback did not restore baseline")
	}

	// An immediate rejection (invalid/unsupported profile) rolls back on the
	// first report instead of waiting for max_failures.
	started3, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p2", Version: 1, SpecJson: rolloutTestSpecV1,
		CanarySessionIds: []string{"sess-1"}, MaxFailures: 5, ProbeTimeoutSec: 30, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start rollout 3: %v", err)
	}
	rollout3 := started3.GetRollout().GetRolloutId()
	if err := svc.HandleProbeResult(ctx, "sess-1", &pb.ShapingProbeResult{
		RolloutId: rollout3, ProfileId: "p2", Version: 1, Ok: false,
		Error: "carrier tcp does not support shaped probes", ErrorCode: "E_PROFILE_UNSUPPORTED",
	}); err != nil {
		t.Fatal(err)
	}
	res, _ = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: rollout3})
	if r := res.GetRollout(); r.GetStatus() != rolloutStatusRolledBack || r.GetReason() != "probe_rejected" ||
		r.GetProbeFailures() != 1 || !strings.Contains(r.GetLastError(), "E_PROFILE_UNSUPPORTED") {
		t.Fatalf("rejected rollout = %+v", r)
	}
	if rolloutProfileActive(t, env, "p2", 1) {
		t.Fatal("rejected candidate remained active")
	}
}

func TestShapingRolloutManualControlsListAndRBAC(t *testing.T) {
	env := newWebTestEnv(t)
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	seedRolloutListener(t, env, "listener-1", "vrf-rollout")
	seedRolloutListener(t, env, "listener-2", "vrf-other")
	seedRolloutSession(t, env, "sess-1", "listener-1", "vrf-rollout", "ONLINE")
	seedRolloutSession(t, env, "sess-2", "listener-2", "vrf-other", "ONLINE")
	if _, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 1, SpecJson: rolloutTestSpecV1, Active: true,
	}); err != nil {
		t.Fatalf("publish baseline listener-1: %v", err)
	}
	if _, err := cs.PublishShapingProfile(ctx, &pb.PublishShapingProfileRequest{
		ListenerId: "listener-2", ProfileId: "p2", Version: 1, SpecJson: rolloutTestSpecV1, Active: true,
	}); err != nil {
		t.Fatalf("publish baseline listener-2: %v", err)
	}
	// Auto-select online sessions when canary_session_ids is empty.
	started, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, SpecJson: rolloutTestSpecV2,
		MaxFailures: 2, ProbeTimeoutSec: 30, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start auto canary: %v", err)
	}
	if got := started.GetRollout().GetCanarySessionIds(); len(got) != 1 || got[0] != "sess-1" {
		t.Fatalf("auto-selected canary sessions = %v", got)
	}
	// Deleting the candidate profile mid-rollout is refused.
	_, err = cs.DeleteShapingProfile(ctx, &pb.DeleteShapingProfileRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2,
	})
	mustStatus(t, err, codes.FailedPrecondition, "rollout")

	// Manual commit is idempotent; rollback after commit is refused.
	committed, err := cs.CommitShapingRollout(ctx, &pb.CommitShapingRolloutRequest{
		RolloutId: started.GetRollout().GetRolloutId(), Reason: "operator_override",
	})
	if err != nil {
		t.Fatalf("manual commit: %v", err)
	}
	if committed.GetRollout().GetStatus() != rolloutStatusCommitted || committed.GetRollout().GetReason() != "operator_override" {
		t.Fatalf("manual commit rollout = %+v", committed.GetRollout())
	}
	again, err := cs.CommitShapingRollout(ctx, &pb.CommitShapingRolloutRequest{RolloutId: started.GetRollout().GetRolloutId()})
	if err != nil || again.GetRollout().GetStatus() != rolloutStatusCommitted {
		t.Fatalf("idempotent commit = %+v err=%v", again, err)
	}
	_, err = cs.RollbackShapingRollout(ctx, &pb.RollbackShapingRolloutRequest{RolloutId: started.GetRollout().GetRolloutId()})
	mustStatus(t, err, codes.FailedPrecondition, "already committed")

	// Manual rollback of a fresh rollout on listener-2.
	second, err := cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-2", ProfileId: "p2", Version: 2, SpecJson: rolloutTestSpecV2,
		CanarySessionIds: []string{"sess-2"}, MaxFailures: 2, ProbeTimeoutSec: 30, DrainTimeoutSec: 1,
	})
	if err != nil {
		t.Fatalf("start listener-2 rollout: %v", err)
	}
	rolled, err := cs.RollbackShapingRollout(ctx, &pb.RollbackShapingRolloutRequest{
		RolloutId: second.GetRollout().GetRolloutId(), Reason: "operator_abort",
	})
	if err != nil {
		t.Fatalf("manual rollback: %v", err)
	}
	if rolled.GetRollout().GetStatus() != rolloutStatusRolledBack || rolled.GetRollout().GetReason() != "operator_abort" {
		t.Fatalf("manual rollback rollout = %+v", rolled.GetRollout())
	}
	rolledAgain, err := cs.RollbackShapingRollout(ctx, &pb.RollbackShapingRolloutRequest{RolloutId: second.GetRollout().GetRolloutId()})
	if err != nil || rolledAgain.GetRollout().GetStatus() != rolloutStatusRolledBack {
		t.Fatalf("idempotent rollback = %+v err=%v", rolledAgain, err)
	}
	if rolloutProfileActive(t, env, "p2", 2) || !rolloutProfileActive(t, env, "p2", 1) {
		t.Fatal("manual rollback on listener-2 did not restore its baseline")
	}

	// Project-scoped account cannot start/list a rollout for another project.
	scopedToken, _ := env.app.tokens.IssuePrincipal(tokenPrincipal{Operator: "scoped-op", Role: "operator", Projects: []string{"vrf-other"}}, time.Hour)
	scopedCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+scopedToken))
	_, err = cs.StartShapingRollout(scopedCtx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, CanarySessionIds: []string{"sess-1"},
	})
	mustStatus(t, err, codes.PermissionDenied, "not assigned")
	_, err = cs.GetShapingRollout(scopedCtx, &pb.GetShapingRolloutRequest{RolloutId: started.GetRollout().GetRolloutId()})
	mustStatus(t, err, codes.PermissionDenied, "not assigned")
	listScope, err := cs.ListShapingRollouts(scopedCtx, &pb.ListShapingRolloutsRequest{})
	if err != nil {
		t.Fatalf("scoped list: %v", err)
	}
	for _, r := range listScope.GetRollouts() {
		if r.GetListenerId() == "listener-1" {
			t.Fatalf("scoped list leaked listener-1 rollout: %+v", r)
		}
	}

	// Listing: listener filter and total list.
	all, err := cs.ListShapingRollouts(ctx, &pb.ListShapingRolloutsRequest{})
	if err != nil || len(all.GetRollouts()) != 2 {
		t.Fatalf("list all = %d err=%v", len(all.GetRollouts()), err)
	}
	filtered, err := cs.ListShapingRollouts(ctx, &pb.ListShapingRolloutsRequest{ListenerId: "listener-2"})
	if err != nil || len(filtered.GetRollouts()) != 1 || filtered.GetRollouts()[0].GetListenerId() != "listener-2" {
		t.Fatalf("list filtered = %+v err=%v", filtered, err)
	}
	_, err = cs.GetShapingRollout(ctx, &pb.GetShapingRolloutRequest{RolloutId: "missing"})
	mustStatus(t, err, codes.NotFound, "")
	_, err = cs.StartShapingRollout(ctx, &pb.StartShapingRolloutRequest{
		ListenerId: "listener-1", ProfileId: "p1", Version: 2, CanarySessionIds: []string{"sess-2"},
	})
	mustStatus(t, err, codes.FailedPrecondition, "does not belong")

	// Named-account RBAC: rollout mutations are admin-only; auditor can read.
	if controlAccountMethodAllowed("operator", "StartShapingRollout") {
		t.Fatal("operator account must not be allowed to start shaping rollouts")
	}
	if !controlAccountMethodAllowed("admin", "StartShapingRollout") ||
		!controlAccountMethodAllowed("admin", "RollbackShapingRollout") {
		t.Fatal("admin account should be allowed to manage rollouts")
	}
	if !controlAccountMethodAllowed("auditor", "GetShapingRollout") ||
		!controlAccountMethodAllowed("auditor", "ListShapingRollouts") ||
		controlAccountMethodAllowed("auditor", "StartShapingRollout") ||
		controlAccountMethodAllowed("auditor", "CommitShapingRollout") {
		t.Fatal("auditor rollout read/write matrix mismatch")
	}
	if controlRoleAllowed("mcp", "StartShapingRollout") {
		t.Fatal("mcp role must not be allowed to start rollouts")
	}
}
