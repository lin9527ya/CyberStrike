package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
)

func seedSecondProjectSession(t *testing.T, env *webTestEnv, vrfID, listenerID, implantUUID string) string {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(ctx, `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES (?, 'lab2', 'HTTP', 'http://127.0.0.1:18080', ?, '["127.0.0.0/8"]', 'ACTIVE', ?, ?)`,
		listenerID, vrfID, now, now); err != nil {
		t.Fatal(err)
	}
	sid, err := env.app.world.RegisterCheckin(ctx, worldCheckin(vrfID, listenerID, implantUUID))
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func bearerCtx(token string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
}

func TestM11OperatorAccountsRBACAndProjectScope(t *testing.T) {
	env, ctrl, sid1, _, _ := newM10PlaybookEnv(t)
	env.app.operatorToken = "root-token"
	sid2 := seedSecondProjectSession(t, env, "vrf-2", "listener-vrf2", "imp-vrf2")
	adminCtx := context.Background()
	loginResp, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: "root-token", ClientName: "root"})
	if err != nil {
		t.Fatalf("bootstrap Login: %v", err)
	}
	adminCtx = bearerCtx(loginResp.GetAccessToken())
	if p, ok := env.app.tokens.ValidatePrincipal(loginResp.GetAccessToken()); !ok || p.Role != roleAdmin || !p.Bootstrap {
		t.Fatalf("bootstrap principal = %+v ok=%v", p, ok)
	}

	// Create operator scoped to vrf-1 only; plaintext token returned once, hash stored.
	created, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{
		Name: "alice", Role: "operator", Projects: []string{"vrf-1"},
	})
	if err != nil {
		t.Fatalf("CreateOperator: %v", err)
	}
	opToken := created.GetToken()
	if !strings.HasPrefix(opToken, "csop_") || len(opToken) < 60 {
		t.Fatalf("unexpected operator token format: %q", opToken)
	}
	opID := created.GetOperator().GetOperatorId()
	var storedHash, projectsJSON string
	if err := env.app.store.DB().QueryRow(`SELECT token_hash, projects_json FROM operators WHERE operator_id = ?`, opID).Scan(&storedHash, &projectsJSON); err != nil {
		t.Fatal(err)
	}
	if storedHash == opToken || storedHash != hashOperatorToken(opToken) || len(storedHash) != 64 {
		t.Fatalf("operator token hash not stored correctly: %q", storedHash)
	}
	if _, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "alice", Role: "operator", Projects: []string{"vrf-1"}}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate operator code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "bad-role", Role: "superuser"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid role code=%v err=%v", status.Code(err), err)
	}

	// Operator token login yields an operator-role session bound to vrf-1.
	opLogin, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: opToken})
	if err != nil {
		t.Fatalf("operator Login: %v", err)
	}
	opSession := opLogin.GetAccessToken()
	opCtx := bearerCtx(opSession)
	principal, ok := env.app.tokens.ValidatePrincipal(opSession)
	if !ok || principal.Role != roleOperator || principal.Operator != "alice" || len(principal.Projects) != 1 || principal.Projects[0] != "vrf-1" {
		t.Fatalf("operator session principal = %+v ok=%v", principal, ok)
	}

	// Account RBAC matrix: operator denied admin ops, auditor read-only.
	for _, method := range []string{"CreateOperator", "ListOperators", "ReloadPolicy", "PublishCapability", "PrepareServerKeyRotation", "ShredEnvelope", "FreezeServer", "CreateEdgeNode"} {
		if controlAccountMethodAllowed(roleOperator, method) {
			t.Errorf("operator account unexpectedly allowed %s", method)
		}
		if !controlAccountMethodAllowed(roleAdmin, method) {
			t.Errorf("admin account denied %s", method)
		}
	}
	for _, method := range []string{"ListSessions", "GetWorldGraph", "ListEvents", "SimulatePolicy", "GetTrace"} {
		if !controlAccountMethodAllowed(roleAuditor, method) {
			t.Errorf("auditor denied read method %s", method)
		}
	}
	for _, method := range []string{"CreateTask", "CreateListener", "DecideApproval", "UpsertProject", "ArchiveProject", "CreateOperator", "ReloadPolicy"} {
		if controlAccountMethodAllowed(roleAuditor, method) {
			t.Errorf("auditor unexpectedly allowed mutation %s", method)
		}
	}
	if err := tokenRBACAuthorize(opCtx, env.app, controlServicePrefix+"CreateOperator"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator tokenRBACAuthorize CreateOperator code=%v", status.Code(err))
	}
	if err := tokenRBACAuthorize(opCtx, env.app, controlServicePrefix+"CreateTask"); err != nil {
		t.Fatalf("operator tokenRBACAuthorize CreateTask: %v", err)
	}

	// Project scoping: lists and mutations only cover vrf-1.
	sessions, err := ctrl.ListSessions(opCtx, &pb.ListSessionsRequest{})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions.GetSessions()) != 1 || sessions.GetSessions()[0].GetSessionId() != sid1 {
		t.Fatalf("scoped sessions = %+v, want only %s", sessions.GetSessions(), sid1)
	}
	projects, err := ctrl.ListProjects(opCtx, &pb.ListProjectsRequest{})
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects.GetProjects()) != 1 || projects.GetProjects()[0].GetProjectId() != "vrf-1" {
		t.Fatalf("scoped projects = %+v", projects.GetProjects())
	}
	if _, err := ctrl.CreateTask(opCtx, &pb.CreateTaskRequest{SessionId: sid2, CapabilityId: "linux.whoami", ParamsJson: []byte("{}")}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateTask vrf-2 code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.CreateTask(opCtx, &pb.CreateTaskRequest{SessionId: sid1, CapabilityId: "linux.whoami", ParamsJson: []byte("{}")}); err != nil {
		t.Fatalf("CreateTask vrf-1: %v", err)
	}
	if _, err := ctrl.CreateListener(opCtx, &pb.CreateListenerRequest{Name: "deny", Url: "http://127.0.0.1:18091", VrfId: "vrf-2", AllowedCidrs: []string{"127.0.0.0/8"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateListener vrf-2 code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.SetSessionHeartbeatPolicy(opCtx, &pb.SetSessionHeartbeatPolicyRequest{SessionId: sid2, SleepSec: 5}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("SetSessionHeartbeatPolicy vrf-2 code=%v err=%v", status.Code(err), err)
	}
	graph, err := ctrl.GetWorldGraph(opCtx, &pb.GetWorldGraphRequest{})
	if err != nil {
		t.Fatalf("scoped GetWorldGraph: %v", err)
	}
	for _, n := range graph.GetNodes() {
		if n.GetVrfId() != "vrf-1" {
			t.Fatalf("scoped graph leaked node from vrf %q", n.GetVrfId())
		}
	}
	// Event/artifact project isolation: outbox events and blob artifacts tied to
	// vrf-2 are hidden from the vrf-1 scoped operator while admin keeps access.
	vrf2Task, err := ctrl.CreateTask(adminCtx, &pb.CreateTaskRequest{SessionId: sid2, CapabilityId: "linux.whoami", ParamsJson: []byte("{}")})
	if err != nil {
		t.Fatalf("admin CreateTask vrf-2: %v", err)
	}
	evResp, err := ctrl.ListEvents(opCtx, &pb.ListEventsRequest{Limit: 500})
	if err != nil {
		t.Fatalf("scoped ListEvents: %v", err)
	}
	if len(evResp.GetEvents()) == 0 {
		t.Fatal("scoped ListEvents returned no vrf-1 events")
	}
	for _, ev := range evResp.GetEvents() {
		if ev.GetAggregateId() == sid2 || ev.GetAggregateId() == vrf2Task.GetTask().GetTaskId() {
			t.Fatalf("scoped ListEvents leaked vrf-2 event: %+v", ev)
		}
	}
	evFilter := ctrl.newProjectEventFilter(opCtx)
	if evFilter.allow("session", sid2) || !evFilter.allow("session", sid1) || evFilter.allow("task", vrf2Task.GetTask().GetTaskId()) || evFilter.allow("operator", opID) {
		t.Fatalf("project event filter misclassified vrf-1/vrf-2/global events")
	}
	if !ctrl.newProjectEventFilter(adminCtx).allow("session", sid2) {
		t.Fatal("admin event filter unexpectedly restricted")
	}
	blobStore, err := blob.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env.app.blobs = blobStore
	artID, _, err := blobStore.Put([]byte("vrf-2-secret-artifact"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.app.store.DB().Exec(`INSERT INTO blobs (artifact_id, size_bytes, mime_type, storage_path, summary, parse_status, created_by_task_id, created_at)
VALUES (?, ?, 'text/plain', ?, '', 'PENDING', ?, ?)`, artID, len("vrf-2-secret-artifact"), artID, vrf2Task.GetTask().GetTaskId(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.GetArtifact(opCtx, &pb.GetArtifactRequest{ArtifactId: artID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped GetArtifact vrf-2 code=%v err=%v, want PermissionDenied", status.Code(err), err)
	}
	if evFilter.allow("artifact", artID) {
		t.Fatal("project event filter allowed vrf-2 artifact event")
	}

	// Operator cannot manage accounts directly even if bypassing the RPC layer.
	if _, err := ctrl.CreateOperator(opCtx, &pb.CreateOperatorRequest{Name: "bob", Role: "operator", Projects: []string{"vrf-1"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator direct CreateOperator code=%v", status.Code(err))
	}

	// Auditor account (read-only) on same project.
	auditor, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "carol", Role: "auditor", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator auditor: %v", err)
	}
	audLogin, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: auditor.GetToken()})
	if err != nil {
		t.Fatal(err)
	}
	audCtx := bearerCtx(audLogin.GetAccessToken())
	if err := tokenRBACAuthorize(audCtx, env.app, controlServicePrefix+"CreateTask"); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("auditor CreateTask authz code=%v", status.Code(err))
	}
	if _, err := ctrl.ListSessions(audCtx, &pb.ListSessionsRequest{}); err != nil {
		t.Fatalf("auditor ListSessions: %v", err)
	}

	// Web Connect: operator token allowed ListSessions (filtered) but denied admin RPC;
	// auditor token denied mutation RPC and POST Web endpoint.
	connectReq := func(method, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/"+method, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := connectReq("ListSessions", opSession, "{}"); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), sid2) {
		t.Fatalf("operator Web ListSessions status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := connectReq("CreateOperator", opSession, `{"name":"eve","role":"operator","projects":["vrf-1"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator Web CreateOperator status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if rec := connectReq("CreateTask", audLogin.GetAccessToken(), `{"sessionId":"`+sid1+`","capabilityId":"linux.whoami","paramsJson":"{}"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor Web CreateTask status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	audGet := httptest.NewRequest(http.MethodGet, "/api/web/projects", nil)
	audGet.Header.Set("Authorization", "Bearer "+audLogin.GetAccessToken())
	audRec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(audRec, audGet)
	if audRec.Code != http.StatusOK {
		t.Fatalf("auditor GET projects status=%d body=%s", audRec.Code, audRec.Body.String())
	}
	audPost := httptest.NewRequest(http.MethodPost, "/api/web/playbook", strings.NewReader(`{"playbookId":"recon-5","sessionId":"`+sid1+`"}`))
	audPost.Header.Set("Authorization", "Bearer "+audLogin.GetAccessToken())
	audPost.Header.Set("Content-Type", "application/json")
	audPostRec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(audPostRec, audPost)
	if audPostRec.Code != http.StatusForbidden {
		t.Fatalf("auditor POST playbook status=%d body=%s, want 403", audPostRec.Code, audPostRec.Body.String())
	}

	// Update (disable) revokes live sessions and blocks login; re-enable works;
	// rotate invalidates the previous token; delete removes the account.
	if _, err := ctrl.UpdateOperator(adminCtx, &pb.UpdateOperatorRequest{OperatorId: opID, Status: "DISABLED"}); err != nil {
		t.Fatalf("disable operator: %v", err)
	}
	if _, ok := env.app.tokens.ValidatePrincipal(opSession); ok {
		t.Fatal("disabled operator session still valid")
	}
	if _, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: opToken}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("disabled operator Login code=%v", status.Code(err))
	}
	if _, err := ctrl.UpdateOperator(adminCtx, &pb.UpdateOperatorRequest{OperatorId: opID, Status: "ACTIVE", Role: "operator", ProjectsSet: true, Projects: []string{"vrf-1", "vrf-2"}}); err != nil {
		t.Fatalf("re-enable operator: %v", err)
	}
	rotated, err := ctrl.RotateOperatorToken(adminCtx, &pb.RotateOperatorTokenRequest{OperatorId: opID})
	if err != nil || rotated.GetToken() == "" || rotated.GetToken() == opToken {
		t.Fatalf("rotate token = %+v err=%v", rotated, err)
	}
	if _, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: opToken}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("old rotated token code=%v", status.Code(err))
	}
	if _, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: rotated.GetToken()}); err != nil {
		t.Fatalf("new rotated token login: %v", err)
	}
	listed, err := ctrl.ListOperators(adminCtx, &pb.ListOperatorsRequest{})
	if err != nil || len(listed.GetOperators()) != 2 {
		t.Fatalf("ListOperators = %+v err=%v", listed, err)
	}
	if raw, _ := json.Marshal(listed); bytes.Contains(raw, []byte(rotated.GetToken())) || bytes.Contains(raw, []byte("token_hash")) {
		t.Fatalf("ListOperators leaked token material: %s", raw)
	}
	if _, err := ctrl.DeleteOperator(adminCtx, &pb.DeleteOperatorRequest{OperatorId: opID}); err != nil {
		t.Fatalf("DeleteOperator: %v", err)
	}
	if _, err := ctrl.Login(adminCtx, &pb.LoginRequest{Token: rotated.GetToken()}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("deleted operator Login code=%v", status.Code(err))
	}
	var audits int
	if err := env.app.store.DB().QueryRow(`SELECT COUNT(1) FROM audit_ledger WHERE action IN ('operator.create','operator.update','operator.token_rotate','operator.delete')`).Scan(&audits); err != nil || audits < 5 {
		t.Fatalf("operator audit rows=%d err=%v", audits, err)
	}
}
