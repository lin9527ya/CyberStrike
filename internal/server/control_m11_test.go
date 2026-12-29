package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestM11ProjectWorkspaceMetadataArchiveGate(t *testing.T) {
	env, ctrl, sid, token, ctx := newM10PlaybookEnv(t)
	db := env.app.store.DB()

	list, err := ctrl.ListProjects(ctx, &pb.ListProjectsRequest{})
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	var implicit *pb.Project
	for _, p := range list.GetProjects() {
		if p.GetProjectId() == "vrf-1" {
			implicit = p
		}
	}
	if implicit == nil || !implicit.GetImplicit() || implicit.GetStatus() != "ACTIVE" || implicit.GetColor() == "" {
		t.Fatalf("implicit vrf-1 project = %+v", implicit)
	}
	if _, err := ctrl.UpsertProject(ctx, &pb.UpsertProjectRequest{Project: &pb.Project{ProjectId: "vrf-1", Color: "red"}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad color code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.UpsertProject(ctx, &pb.UpsertProjectRequest{Project: &pb.Project{ProjectId: "bad id"}}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad id code=%v err=%v", status.Code(err), err)
	}
	up, err := ctrl.UpsertProject(ctx, &pb.UpsertProjectRequest{Project: &pb.Project{
		ProjectId: "vrf-1", Name: "红队演练一", Description: "HVAC 目标", Color: "#16A34A",
	}})
	if err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	if up.GetProject().GetName() != "红队演练一" || up.GetProject().GetColor() != "#16a34a" || up.GetProject().GetImplicit() {
		t.Fatalf("upserted = %+v", up.GetProject())
	}
	list, _ = ctrl.ListProjects(ctx, &pb.ListProjectsRequest{})
	foundExplicit := false
	for _, p := range list.GetProjects() {
		if p.GetProjectId() == "vrf-1" {
			foundExplicit = !p.GetImplicit() && p.GetName() == "红队演练一" && p.GetColor() == "#16a34a"
		}
	}
	if !foundExplicit {
		t.Fatalf("explicit project not listed: %+v", list.GetProjects())
	}
	var audits, outbox int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'project.upsert' AND target_id = 'vrf-1'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("project.upsert audit=%d err=%v", audits, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM outbox WHERE topic = 'project.upsert' AND aggregate_id = 'vrf-1'`).Scan(&outbox); err != nil || outbox != 1 {
		t.Fatalf("project.upsert outbox=%d err=%v", outbox, err)
	}

	// Archive blocks new listeners, enrollments, envelopes and tasks in the VRF.
	arch, err := ctrl.ArchiveProject(ctx, &pb.ArchiveProjectRequest{ProjectId: "vrf-1", Archived: true})
	if err != nil || arch.GetProject().GetStatus() != "ARCHIVED" {
		t.Fatalf("ArchiveProject = %+v err=%v", arch, err)
	}
	if _, err := ctrl.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "blocked", Url: "http://127.0.0.1:18081", VrfId: "vrf-1", AllowedCidrs: []string{"127.0.0.0/8"},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateListener on archived project code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.CreateTask(ctx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.whoami", ParamsJson: []byte("{}"),
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateTask on archived project code=%v err=%v", status.Code(err), err)
	}
	if _, err := ctrl.CreateEnvelope(ctx, &pb.CreateEnvelopeRequest{
		VrfId: "vrf-1", CapabilityIds: []string{"linux.whoami"}, MaxNoiseTier: 1, RiskBudget: 10, TtlSeconds: 300,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateEnvelope on archived project code=%v err=%v", status.Code(err), err)
	}
	pub := bytes.Repeat([]byte{1}, 32)
	if _, err := ctrl.EnrollImplant(ctx, &pb.EnrollImplantRequest{
		ImplantUuid: "imp-arch", KeyId: "key-arch", StaticPublicKey: pub, ListenerId: "listener-m10", Name: "blocked",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("EnrollImplant on archived project code=%v err=%v", status.Code(err), err)
	}
	var archivedAudit int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'project.archive' AND target_id = 'vrf-1'`).Scan(&archivedAudit); err != nil || archivedAudit != 1 {
		t.Fatalf("project.archive audit=%d err=%v", archivedAudit, err)
	}

	// Unarchive restores normal governed paths without touching existing data.
	if _, err := ctrl.ArchiveProject(ctx, &pb.ArchiveProjectRequest{ProjectId: "vrf-1", Archived: false}); err != nil {
		t.Fatalf("unarchive: %v", err)
	}
	if _, err := ctrl.CreateTask(ctx, &pb.CreateTaskRequest{
		SessionId: sid, CapabilityId: "linux.whoami", ParamsJson: []byte("{}"),
	}); err != nil {
		t.Fatalf("CreateTask after unarchive: %v", err)
	}
	if _, err := ctrl.CreateListener(ctx, &pb.CreateListenerRequest{
		Name: "allowed", Url: "http://127.0.0.1:18082", VrfId: "vrf-1", AllowedCidrs: []string{"127.0.0.0/8"},
	}); err != nil {
		t.Fatalf("CreateListener after unarchive: %v", err)
	}

	// Web project API (operator auth): list, upsert and archive item route.
	webReq := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		return rec
	}
	rec := webReq(http.MethodGet, "/api/web/projects", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET web projects status=%d body=%s", rec.Code, rec.Body.String())
	}
	var webList struct {
		Projects []map[string]any `json:"projects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &webList); err != nil || len(webList.Projects) == 0 {
		t.Fatalf("web projects body=%s err=%v", rec.Body.String(), err)
	}
	rec = webReq(http.MethodPost, "/api/web/projects", `{"projectId":"vrf-web","name":"Web 项目","color":"#0891b2"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST web project status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = webReq(http.MethodPost, "/api/web/projects/vrf-web/archive", "")
	if rec.Code != http.StatusOK || !bytes.Contains(rec.Body.Bytes(), []byte(`"ARCHIVED"`)) {
		t.Fatalf("archive web project status=%d body=%s", rec.Code, rec.Body.String())
	}
}
