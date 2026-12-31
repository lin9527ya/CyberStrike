package server

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestJobManagerRegisterListCancelAudit(t *testing.T) {
	env := newWebTestEnv(t)
	ctx := crudAuthContext(t, env)
	cs := NewControlServer(env.app)

	var cancelled atomic.Bool
	var jobID string
	rec, err := env.app.registerJob(context.Background(), jobSpec{
		Kind: jobKindTunnelForward, SessionID: "sess-1", VRFID: "vrf-lab", Operator: "alice",
		Target: "10.0.0.5:445", Summary: "forward -> 10.0.0.5:445",
		Cancel: func(reason string) error {
			cancelled.Store(true)
			env.app.finishJob(jobID, jobStateCancelled, reason)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("registerJob: %v", err)
	}
	jobID = rec.jobID
	env.app.addJobBytes(jobID, 12, 34)

	listed, err := cs.ListJobs(ctx, &pb.ListJobsRequest{SessionId: "sess-1"})
	if err != nil {
		t.Fatalf("ListJobs: %v", err)
	}
	if len(listed.GetJobs()) != 1 {
		t.Fatalf("jobs = %+v", listed.GetJobs())
	}
	job := listed.GetJobs()[0]
	if job.GetJobId() != jobID || job.GetKind() != jobKindTunnelForward || job.GetState() != jobStateRunning ||
		job.GetBytesIn() != 12 || job.GetBytesOut() != 34 || !job.GetCancelable() || job.GetVrfId() != "vrf-lab" {
		t.Fatalf("job snapshot = %+v", job)
	}

	cancelledResp, err := cs.CancelJob(ctx, &pb.CancelJobRequest{JobId: jobID, Reason: "operator_cancel"})
	if err != nil {
		t.Fatalf("CancelJob: %v", err)
	}
	if !cancelled.Load() || cancelledResp.GetJob().GetState() != jobStateCancelled {
		t.Fatalf("cancel result = %+v cancelled=%v", cancelledResp.GetJob(), cancelled.Load())
	}
	active, err := cs.ListJobs(ctx, &pb.ListJobsRequest{})
	if err != nil || len(active.GetJobs()) != 0 {
		t.Fatalf("active jobs after cancel = %+v err=%v", active.GetJobs(), err)
	}
	history, err := cs.ListJobs(ctx, &pb.ListJobsRequest{IncludeFinished: true, Kind: jobKindTunnelForward})
	if err != nil || len(history.GetJobs()) != 1 || history.GetJobs()[0].GetState() != jobStateCancelled ||
		history.GetJobs()[0].GetFinishedAt() == nil {
		t.Fatalf("history = %+v err=%v", history.GetJobs(), err)
	}
	if _, err := cs.CancelJob(ctx, &pb.CancelJobRequest{JobId: jobID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("cancel finished job code = %v err=%v", status.Code(err), err)
	}
	if _, err := cs.CancelJob(ctx, &pb.CancelJobRequest{JobId: "missing"}); status.Code(err) != codes.NotFound {
		t.Fatalf("cancel missing job code = %v err=%v", status.Code(err), err)
	}

	// Audit/outbox records for open/cancel/close.
	for _, want := range []struct{ table, key, value string }{
		{"outbox", "topic", "job.opened"},
		{"outbox", "topic", "job.canceled"},
		{"outbox", "topic", "job.closed"},
		{"audit_ledger", "action", "job.cancel"},
	} {
		var n int
		q := "SELECT COUNT(1) FROM " + want.table + " WHERE " + want.key + " = ?"
		if err := env.app.store.DB().QueryRow(q, want.value).Scan(&n); err != nil || n < 1 {
			t.Fatalf("expected %s %s=%s (n=%d err=%v)", want.table, want.key, want.value, n, err)
		}
	}
}

func TestJobManagerPerSessionLimitAndUncancelable(t *testing.T) {
	env := newWebTestEnv(t)
	mgr := env.app.jobManager()
	for i := 0; i < jobMaxPerSession; i++ {
		if _, err := mgr.register(jobSpec{Kind: jobKindPTY, SessionID: "s1", Summary: "pty"}); err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
	}
	if _, err := mgr.register(jobSpec{Kind: jobKindPTY, SessionID: "s1"}); err == nil || !strings.Contains(err.Error(), "too many active jobs") {
		t.Fatalf("limit error = %v", err)
	}
	if _, err := mgr.register(jobSpec{Kind: jobKindPTY, SessionID: "s2"}); err != nil {
		t.Fatalf("other session should not be limited: %v", err)
	}
	// A job without a cancel callback is listed but cannot be cancelled.
	rec, err := env.app.registerJob(context.Background(), jobSpec{Kind: jobKindPTY, SessionID: "s3", Operator: "op"})
	if err != nil {
		t.Fatal(err)
	}
	cs := NewControlServer(env.app)
	ctx := crudAuthContext(t, env)
	if _, err := cs.CancelJob(ctx, &pb.CancelJobRequest{JobId: rec.jobID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("uncancelable job cancel code = %v err=%v", status.Code(err), err)
	}
	// Shutdown marks remaining active jobs cancelled.
	mgr.shutdown("server_shutdown")
	if got := mgr.get(rec.jobID); got == nil || got.snapshot().GetState() != jobStateCancelled {
		t.Fatalf("shutdown job = %+v", got.snapshot())
	}
}

func seedPayloadRow(t *testing.T, env *webTestEnv, listenerID, implantUUID string) {
	t.Helper()
	if _, err := env.app.store.DB().Exec(`
INSERT INTO listeners (listener_id, name, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES (?, ?, 'http://127.0.0.1:8080', 'vrf-lab', '["127.0.0.0/8"]', 'ACTIVE', 1, 1)`, listenerID, listenerID); err != nil {
		t.Fatalf("insert listener: %v", err)
	}
	if _, err := env.app.store.DB().Exec(`
INSERT INTO implants (implant_uuid, key_id, static_public_key, listener_id, name, status, profile_json, created_at)
VALUES (?, ?, ?, ?, ?, 'ACTIVE', '{}', 1)`, implantUUID, "key-"+implantUUID, make([]byte, 32), listenerID, implantUUID); err != nil {
		t.Fatalf("insert implant: %v", err)
	}
}

func TestPayloadVersionLineageAndDiff(t *testing.T) {
	env := newWebTestEnv(t)
	seedPayloadRow(t, env, "lis-p", "imp-p")
	ctx := crudAuthContext(t, env)
	cs := NewControlServer(env.app)
	sha1 := strings.Repeat("a", 64)
	sha2 := strings.Repeat("b", 64)
	spec1 := `{"goos":"linux","goarch":"amd64","sleep_sec":5,"edge":false,"nested":{"a":1,"b":[1,2]}}`
	spec2 := `{"goos":"linux","goarch":"amd64","sleep_sec":10,"edge":true,"bof":true,"nested":{"a":2,"b":[1,2]}}`
	killDate := timestamppb.New(time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC))

	r1, err := cs.RecordPayload(ctx, &pb.RecordPayloadRequest{
		ImplantUuid: "imp-p", ListenerId: "lis-p", Name: "agent", Sha256: sha1,
		BuildSpecJson: spec1, KillDate: killDate, Origin: "cli-build", SizeBytes: 100,
	})
	if err != nil {
		t.Fatalf("RecordPayload v1: %v", err)
	}
	p1 := r1.GetPayload()
	if p1.GetVersion() != 1 || p1.GetParentPayloadId() != "" || p1.GetOrigin() != "cli-build" || p1.GetSizeBytes() != 100 {
		t.Fatalf("payload v1 = %+v", p1)
	}
	// A different name starts its own lineage at version 1.
	other, err := cs.RecordPayload(ctx, &pb.RecordPayloadRequest{
		ImplantUuid: "imp-p", ListenerId: "lis-p", Name: "other", Sha256: sha1, BuildSpecJson: spec1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if other.GetPayload().GetVersion() != 1 || other.GetPayload().GetOrigin() != "record" {
		t.Fatalf("other name lineage = %+v", other.GetPayload())
	}
	r2, err := cs.RecordPayload(ctx, &pb.RecordPayloadRequest{
		ImplantUuid: "imp-p", ListenerId: "lis-p", Name: "agent", Sha256: sha2,
		BuildSpecJson: spec2, KillDate: killDate, Origin: "web-build", SizeBytes: 135,
	})
	if err != nil {
		t.Fatalf("RecordPayload v2: %v", err)
	}
	p2 := r2.GetPayload()
	if p2.GetVersion() != 2 || p2.GetParentPayloadId() != p1.GetPayloadId() || p2.GetOrigin() != "web-build" || p2.GetSizeBytes() != 135 {
		t.Fatalf("payload v2 = %+v", p2)
	}

	listed, err := cs.ListPayloads(ctx, &pb.ListPayloadsRequest{})
	if err != nil || len(listed.GetPayloads()) != 3 {
		t.Fatalf("ListPayloads = %+v err=%v", listed.GetPayloads(), err)
	}
	foundV2 := false
	for _, p := range listed.GetPayloads() {
		if p.GetPayloadId() == p2.GetPayloadId() {
			foundV2 = p.GetVersion() == 2 && p.GetParentPayloadId() == p1.GetPayloadId() && p.GetSizeBytes() == 135
		}
	}
	if !foundV2 {
		t.Fatalf("ListPayloads missing lineage fields: %+v", listed.GetPayloads())
	}

	diff, err := cs.DiffPayloads(ctx, &pb.DiffPayloadsRequest{
		FromPayloadId: p1.GetPayloadId(), ToPayloadId: p2.GetPayloadId(),
	})
	if err != nil {
		t.Fatalf("DiffPayloads: %v", err)
	}
	if diff.GetIdentical() || !diff.GetSha256Changed() || diff.GetSizeDelta() != 35 {
		t.Fatalf("diff summary = %+v", diff)
	}
	changes := map[string]string{}
	for _, ch := range diff.GetChanges() {
		changes[ch.GetField()] = ch.GetPrevious() + "->" + ch.GetCurrent()
	}
	for _, field := range []string{"version", "parent_payload_id", "origin", "sha256", "size_bytes", "build_spec.sleep_sec", "build_spec.edge", "build_spec.bof", "build_spec.nested.a"} {
		if _, ok := changes[field]; !ok {
			t.Errorf("diff missing field %q: %v", field, changes)
		}
	}
	if changes["build_spec.sleep_sec"] != "5->10" || changes["build_spec.edge"] != "false->true" {
		t.Errorf("diff values = %v", changes)
	}
	if _, ok := changes["build_spec.nested.b"]; ok {
		t.Errorf("unchanged array should not appear in diff: %v", changes)
	}
	same, err := cs.DiffPayloads(ctx, &pb.DiffPayloadsRequest{
		FromPayloadId: p1.GetPayloadId(), ToPayloadId: p1.GetPayloadId(),
	})
	if err != nil || !same.GetIdentical() || len(same.GetChanges()) != 0 {
		t.Fatalf("self diff = %+v err=%v", same, err)
	}
	if _, err := cs.DiffPayloads(ctx, &pb.DiffPayloadsRequest{FromPayloadId: "missing", ToPayloadId: p1.GetPayloadId()}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing payload diff code = %v err=%v", status.Code(err), err)
	}

	// RBAC helpers: auditor can read/ListJobs/DiffPayloads but not CancelJob.
	if !controlAccountMethodAllowed("auditor", "DiffPayloads") || !controlAccountMethodAllowed("auditor", "ListJobs") ||
		controlAccountMethodAllowed("auditor", "CancelJob") || !controlAccountMethodAllowed("operator", "CancelJob") {
		t.Fatal("unexpected job/payload RBAC matrix")
	}
}
