package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestM11TargetRateLocksAndTrafficPolicy(t *testing.T) {
	env, ctrl, sid, _, _ := newM10PlaybookEnv(t)
	env.app.operatorToken = "root-token"
	db := env.app.store.DB()

	adminLogin, err := ctrl.Login(t.Context(), &pb.LoginRequest{Token: "root-token", ClientName: "root"})
	if err != nil {
		t.Fatalf("admin Login: %v", err)
	}
	adminCtx := bearerCtx(adminLogin.GetAccessToken())
	bobOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "bob", Role: "operator", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator bob: %v", err)
	}
	bobLogin, err := ctrl.Login(t.Context(), &pb.LoginRequest{Token: bobOp.GetToken()})
	if err != nil {
		t.Fatalf("bob Login: %v", err)
	}
	bobCtx := bearerCtx(bobLogin.GetAccessToken())
	audOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "aud", Role: "auditor", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator auditor: %v", err)
	}
	audLogin, err := ctrl.Login(t.Context(), &pb.LoginRequest{Token: audOp.GetToken()})
	if err != nil {
		t.Fatalf("auditor Login: %v", err)
	}
	audCtx := bearerCtx(audLogin.GetAccessToken())

	// Input validation.
	if _, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{LockKey: "  ", MaxReqPerWindow: 1}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("blank lock key code=%v", status.Code(err))
	}
	if _, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{LockKey: "k", MaxReqPerWindow: 1, WindowSeconds: 999999}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid window code=%v", status.Code(err))
	}
	if _, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{LockKey: "k", MaxReqPerWindow: 1, TtlSeconds: 9999999}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid ttl code=%v", status.Code(err))
	}

	// Acquire: holder is the caller identity; defaults fill window/ttl.
	acquired, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{
		LockKey: "target=10.0.0.5:80", MaxReqPerWindow: 2, WindowSeconds: 60, TtlSeconds: 120,
	})
	if err != nil {
		t.Fatalf("AcquireTargetRateLock: %v", err)
	}
	lock := acquired.GetLock()
	if lock.GetLockKey() != "target=10.0.0.5:80" || lock.GetActiveHolderId() != "root" ||
		lock.GetMaxReqPerWindow() != 2 || lock.GetWindowSeconds() != 60 || lock.GetWindowReqCount() != 0 ||
		lock.GetWindowStartAt() == nil || lock.GetExpiresAt() == nil {
		t.Fatalf("acquired lock = %+v", lock)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'target_ratelock.acquire' AND target_id = 'target=10.0.0.5:80'`); n != 1 {
		t.Fatalf("target_ratelock.acquire audit count = %d", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'target_ratelock.acquired' AND aggregate_id = 'target=10.0.0.5:80'`); n != 1 {
		t.Fatalf("target_ratelock.acquired outbox count = %d", n)
	}
	if _, err := ctrl.AcquireTargetRateLock(bobCtx, &pb.AcquireTargetRateLockRequest{LockKey: "target=10.0.0.5:80", MaxReqPerWindow: 1}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("other holder acquire code=%v, want FailedPrecondition", status.Code(err))
	}
	// Same holder re-acquire updates parameters without resetting the window.
	reacquired, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{
		LockKey: "target=10.0.0.5:80", MaxReqPerWindow: 5, WindowSeconds: 30, TtlSeconds: 180,
	})
	if err != nil || reacquired.GetLock().GetMaxReqPerWindow() != 5 || reacquired.GetLock().GetWindowSeconds() != 30 {
		t.Fatalf("re-acquire = %+v err=%v", reacquired, err)
	}
	// List is visible to operator and auditor accounts.
	listed, err := ctrl.ListTargetRateLocks(bobCtx, &pb.ListTargetRateLocksRequest{})
	if err != nil || len(listed.GetLocks()) != 1 {
		t.Fatalf("bob ListTargetRateLocks = %+v err=%v", listed, err)
	}
	if _, err := ctrl.ListTargetRateLocks(audCtx, &pb.ListTargetRateLocksRequest{}); err != nil {
		t.Fatalf("auditor ListTargetRateLocks: %v", err)
	}
	// Renew by holder; other holder denied.
	renewed, err := ctrl.RenewTargetRateLock(adminCtx, &pb.RenewTargetRateLockRequest{LockKey: "target=10.0.0.5:80", TtlSeconds: 300})
	if err != nil || !renewed.GetLock().GetExpiresAt().AsTime().After(lock.GetExpiresAt().AsTime()) {
		t.Fatalf("RenewTargetRateLock = %+v err=%v", renewed, err)
	}
	if _, err := ctrl.RenewTargetRateLock(bobCtx, &pb.RenewTargetRateLockRequest{LockKey: "target=10.0.0.5:80"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("bob renew code=%v", status.Code(err))
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'target_ratelock.renewed'`); n != 1 {
		t.Fatalf("target_ratelock.renewed outbox count = %d", n)
	}
	if _, err := ctrl.ReleaseTargetRateLock(bobCtx, &pb.ReleaseTargetRateLockRequest{LockKey: "target=10.0.0.5:80"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("bob release code=%v", status.Code(err))
	}
	if _, err := ctrl.ReleaseTargetRateLock(adminCtx, &pb.ReleaseTargetRateLockRequest{LockKey: "target=10.0.0.5:80"}); err != nil {
		t.Fatalf("ReleaseTargetRateLock: %v", err)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM target_rate_locks`); n != 0 {
		t.Fatalf("locks after release = %d", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'target_ratelock.released'`); n != 1 {
		t.Fatalf("target_ratelock.released outbox count = %d", n)
	}
	if _, err := ctrl.ReleaseTargetRateLock(adminCtx, &pb.ReleaseTargetRateLockRequest{LockKey: "target=10.0.0.5:80"}); status.Code(err) != codes.NotFound {
		t.Fatalf("release missing code=%v", status.Code(err))
	}

	// Direct handler role guards.
	if _, err := ctrl.AcquireTargetRateLock(audCtx, &pb.AcquireTargetRateLockRequest{LockKey: "aud-x", MaxReqPerWindow: 1}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("auditor direct acquire code=%v", status.Code(err))
	}
	if _, err := ctrl.SetSessionTrafficPolicy(audCtx, &pb.SetSessionTrafficPolicyRequest{SessionId: sid, BlobKbps: 10}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("auditor direct SetSessionTrafficPolicy code=%v", status.Code(err))
	}
	for _, method := range []string{"ListTargetRateLocks"} {
		if !controlAccountMethodAllowed(roleAuditor, method) || controlAccountMethodAllowed(roleAuditor, "AcquireTargetRateLock") {
			t.Fatalf("auditor RBAC mismatch for %s", method)
		}
		if controlRoleAllowed("mcp", controlServicePrefix+method) {
			t.Fatalf("mcp allowed %s", method)
		}
	}

	// Task creation consumption gate: lock holder may submit up to the window
	// budget; another account is rejected by holder identity; other keys pass.
	if _, err := ctrl.AcquireTargetRateLock(adminCtx, &pb.AcquireTargetRateLockRequest{
		LockKey: "target=10.0.0.5:80", MaxReqPerWindow: 1, WindowSeconds: 60, TtlSeconds: 300,
	}); err != nil {
		t.Fatalf("re-acquire for task gate: %v", err)
	}
	if _, err := ctrl.CreateTask(adminCtx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.port_check", ParamsJson: []byte(`{"target":"10.0.0.5:80"}`),
	}); err != nil {
		t.Fatalf("holder CreateTask: %v", err)
	}
	if _, err := ctrl.CreateTask(adminCtx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.port_check", ParamsJson: []byte(`{"target":"10.0.0.5:80"}`),
	}); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("exhausted window code=%v, want ResourceExhausted", status.Code(err))
	}
	if _, err := ctrl.CreateTask(bobCtx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.port_check", ParamsJson: []byte(`{"target":"10.0.0.5:80"}`),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("non-holder CreateTask code=%v, want FailedPrecondition", status.Code(err))
	}
	if _, err := ctrl.CreateTask(bobCtx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.port_check", ParamsJson: []byte(`{"target":"10.0.0.6:80"}`),
	}); err != nil {
		t.Fatalf("unlocked target CreateTask: %v", err)
	}

	// Session traffic policy: set, surfaces in ListSessions, clear advances gen.
	tp, err := ctrl.SetSessionTrafficPolicy(adminCtx, &pb.SetSessionTrafficPolicyRequest{
		SessionId: sid, BlobKbps: 128, TasksPerMin: 30,
	})
	if err != nil || tp.GetGeneration() != 1 || tp.GetBlobKbps() != 128 || tp.GetTasksPerMin() != 30 || tp.GetCleared() {
		t.Fatalf("SetSessionTrafficPolicy = %+v err=%v", tp, err)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'session.traffic_policy' AND target_id = ?`, sid); n != 1 {
		t.Fatalf("session.traffic_policy audit count = %d", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'session.traffic_policy' AND aggregate_id = ?`, sid); n != 1 {
		t.Fatalf("session.traffic_policy outbox count = %d", n)
	}
	sessionsResp, err := ctrl.ListSessions(adminCtx, &pb.ListSessionsRequest{})
	if err != nil || len(sessionsResp.GetSessions()) != 1 {
		t.Fatalf("ListSessions = %+v err=%v", sessionsResp, err)
	}
	summary := sessionsResp.GetSessions()[0]
	if summary.GetTrafficPolicy().GetBlobKbps() != 128 || summary.GetTrafficPolicy().GetTasksPerMin() != 30 || summary.GetTrafficPolicyGeneration() != 1 {
		t.Fatalf("session summary traffic = %+v gen=%d", summary.GetTrafficPolicy(), summary.GetTrafficPolicyGeneration())
	}
	// Bob (scoped to vrf-1) may update; a scoped miss / bad bounds fail.
	if _, err := ctrl.SetSessionTrafficPolicy(bobCtx, &pb.SetSessionTrafficPolicyRequest{SessionId: sid, TasksPerMin: 60}); err != nil {
		t.Fatalf("bob SetSessionTrafficPolicy: %v", err)
	}
	if _, err := ctrl.SetSessionTrafficPolicy(adminCtx, &pb.SetSessionTrafficPolicyRequest{SessionId: "missing-session", BlobKbps: 1}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing session code=%v", status.Code(err))
	}
	if _, err := ctrl.SetSessionTrafficPolicy(adminCtx, &pb.SetSessionTrafficPolicyRequest{SessionId: sid, BlobKbps: maxTrafficBlobKbps + 1}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized blob_kbps code=%v", status.Code(err))
	}
	cleared, err := ctrl.SetSessionTrafficPolicy(adminCtx, &pb.SetSessionTrafficPolicyRequest{SessionId: sid})
	if err != nil || !cleared.GetCleared() || cleared.GetGeneration() != 3 || cleared.GetBlobKbps() != 0 || cleared.GetTasksPerMin() != 0 {
		t.Fatalf("clear traffic policy = %+v err=%v", cleared, err)
	}
	sessionsResp, _ = ctrl.ListSessions(adminCtx, &pb.ListSessionsRequest{})
	if sessionsResp.GetSessions()[0].GetTrafficPolicy() != nil || sessionsResp.GetSessions()[0].GetTrafficPolicyGeneration() != 3 {
		t.Fatalf("cleared summary traffic = %+v gen=%d", sessionsResp.GetSessions()[0].GetTrafficPolicy(), sessionsResp.GetSessions()[0].GetTrafficPolicyGeneration())
	}

	// Connect-JSON bridge: acquire/list work for operator token, auditor write 403.
	connect := func(method, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/"+method, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		return rec
	}
	rec := connect("AcquireTargetRateLock", adminLogin.GetAccessToken(), `{"lock_key":"web=lock","max_req_per_window":2,"window_seconds":30,"ttl_seconds":60}`)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"activeHolderId":"root"`)) {
		t.Fatalf("Web AcquireTargetRateLock status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = connect("ListTargetRateLocks", adminLogin.GetAccessToken(), `{}`)
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte("web=lock")) {
		t.Fatalf("Web ListTargetRateLocks status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := connect("AcquireTargetRateLock", audLogin.GetAccessToken(), `{"lock_key":"aud=lock","max_req_per_window":1}`); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor Web AcquireTargetRateLock status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := connect("SetSessionTrafficPolicy", adminLogin.GetAccessToken(), `{"session_id":"`+sid+`","blob_kbps":64,"tasks_per_min":12}`); rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"generation":4`)) {
		t.Fatalf("Web SetSessionTrafficPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := connect("SetSessionTrafficPolicy", audLogin.GetAccessToken(), `{"session_id":"`+sid+`","blob_kbps":64}`); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor Web SetSessionTrafficPolicy status=%d body=%s", rec.Code, rec.Body.String())
	}
}
