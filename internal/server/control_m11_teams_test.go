package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestM11TeamsMembershipInvitesAndProjectScope(t *testing.T) {
	env, ctrl, sid1, _, _ := newM10PlaybookEnv(t)
	env.app.operatorToken = "root-token"
	db := env.app.store.DB()

	adminLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: "root-token", ClientName: "root"})
	adminCtx := bearerCtx(adminLogin.GetAccessToken())

	aliceOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "alice", Role: "operator"})
	if err != nil {
		t.Fatalf("CreateOperator alice: %v", err)
	}
	bobOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "bob", Role: "operator"})
	if err != nil {
		t.Fatalf("CreateOperator bob: %v", err)
	}
	carolOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "carol", Role: "auditor", Projects: []string{"vrf-1"}})
	if err != nil {
		t.Fatalf("CreateOperator carol: %v", err)
	}
	daveOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "dave", Role: "operator"})
	if err != nil {
		t.Fatalf("CreateOperator dave: %v", err)
	}
	aliceLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: aliceOp.GetToken()})
	aliceCtx := bearerCtx(aliceLogin.GetAccessToken())
	bobLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: bobOp.GetToken()})
	bobToken := bobLogin.GetAccessToken()
	bobCtx := bearerCtx(bobToken)
	carolLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: carolOp.GetToken()})
	daveLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: daveOp.GetToken()})
	daveCtx := bearerCtx(daveLogin.GetAccessToken())

	// alice creates a team and becomes its first owner.
	created, err := ctrl.CreateTeam(aliceCtx, &pb.CreateTeamRequest{Name: "Red Team A", Description: "primary engagement"})
	if err != nil {
		t.Fatalf("CreateTeam alice: %v", err)
	}
	team1 := created.GetTeam()
	if team1.GetName() != "Red Team A" || team1.GetStatus() != "ACTIVE" || team1.GetCallerRole() != "owner" || team1.GetMemberCount() != 1 {
		t.Fatalf("created team = %+v", team1)
	}
	team1ID := team1.GetTeamId()
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'team.create' AND target_id = ?`, team1ID); n != 1 {
		t.Fatalf("team.create audit count = %d, want 1", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'team.created' AND aggregate_id = ?`, team1ID); n != 1 {
		t.Fatalf("team.created outbox count = %d, want 1", n)
	}

	// admin creates a second team without a membership row; only admin can see it.
	adminCreated, err := ctrl.CreateTeam(adminCtx, &pb.CreateTeamRequest{Name: "Team B"})
	if err != nil {
		t.Fatalf("CreateTeam admin: %v", err)
	}
	team2ID := adminCreated.GetTeam().GetTeamId()
	if adminCreated.GetTeam().GetCallerRole() != "" || adminCreated.GetTeam().GetMemberCount() != 0 {
		t.Fatalf("admin-created team = %+v", adminCreated.GetTeam())
	}
	teams, err := ctrl.ListTeams(aliceCtx, &pb.ListTeamsRequest{})
	if err != nil || len(teams.GetTeams()) != 1 || teams.GetTeams()[0].GetTeamId() != team1ID {
		t.Fatalf("alice ListTeams = %+v err=%v", teams, err)
	}
	teams, err = ctrl.ListTeams(adminCtx, &pb.ListTeamsRequest{})
	if err != nil || len(teams.GetTeams()) != 2 {
		t.Fatalf("admin ListTeams = %+v err=%v", teams, err)
	}
	teams, err = ctrl.ListTeams(bobCtx, &pb.ListTeamsRequest{})
	if err != nil || len(teams.GetTeams()) != 0 {
		t.Fatalf("bob ListTeams = %+v err=%v", teams, err)
	}
	if _, err := ctrl.ListTeamMembers(bobCtx, &pb.ListTeamMembersRequest{TeamId: team1ID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-member ListTeamMembers code=%v", status.Code(err))
	}

	// Team metadata update and non-member/auditor authorization.
	updated, err := ctrl.UpdateTeam(aliceCtx, &pb.UpdateTeamRequest{TeamId: team1ID, Name: "Red Team Alpha", Description: "updated", DescriptionSet: true})
	if err != nil || updated.GetTeam().GetName() != "Red Team Alpha" || updated.GetTeam().GetDescription() != "updated" {
		t.Fatalf("UpdateTeam alice = %+v err=%v", updated, err)
	}
	if _, err := ctrl.UpdateTeam(bobCtx, &pb.UpdateTeamRequest{TeamId: team1ID, Name: "hijack"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("non-member UpdateTeam code=%v", status.Code(err))
	}
	if _, err := ctrl.CreateTeam(aliceCtx, &pb.CreateTeamRequest{Name: "   "}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("blank team name code=%v", status.Code(err))
	}
	if _, err := ctrl.UpdateTeam(aliceCtx, &pb.UpdateTeamRequest{TeamId: team1ID, Status: "BOGUS"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("bad team status code=%v", status.Code(err))
	}

	// Add bob as member; target validation and duplicate handling.
	added, err := ctrl.AddTeamMember(aliceCtx, &pb.AddTeamMemberRequest{TeamId: team1ID, OperatorId: bobOp.GetOperator().GetOperatorId(), TeamRole: "member"})
	if err != nil || added.GetMember().GetTeamRole() != "member" || added.GetMember().GetOperatorName() != "bob" {
		t.Fatalf("AddTeamMember bob = %+v err=%v", added, err)
	}
	if _, err := ctrl.AddTeamMember(aliceCtx, &pb.AddTeamMemberRequest{TeamId: team1ID, OperatorId: bobOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("duplicate AddTeamMember code=%v", status.Code(err))
	}
	if _, err := ctrl.AddTeamMember(aliceCtx, &pb.AddTeamMemberRequest{TeamId: team1ID, OperatorId: "missing-operator"}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing operator AddTeamMember code=%v", status.Code(err))
	}
	if _, err := ctrl.AddTeamMember(aliceCtx, &pb.AddTeamMemberRequest{TeamId: team1ID, OperatorId: bobOp.GetOperator().GetOperatorId(), TeamRole: "root"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invalid team role code=%v", status.Code(err))
	}
	// bob is a member but not a manager.
	if _, err := ctrl.UpdateTeam(bobCtx, &pb.UpdateTeamRequest{TeamId: team1ID, Name: "nope"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("member UpdateTeam code=%v", status.Code(err))
	}
	if _, err := ctrl.CreateTeamInvite(bobCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: daveOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("member CreateTeamInvite code=%v", status.Code(err))
	}

	// Last owner cannot be removed or demoted.
	if _, err := ctrl.RemoveTeamMember(aliceCtx, &pb.RemoveTeamMemberRequest{TeamId: team1ID, OperatorId: aliceOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("remove last owner code=%v", status.Code(err))
	}
	if _, err := ctrl.UpdateTeamMember(aliceCtx, &pb.UpdateTeamMemberRequest{TeamId: team1ID, OperatorId: aliceOp.GetOperator().GetOperatorId(), TeamRole: "member"}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("demote last owner code=%v", status.Code(err))
	}
	members, err := ctrl.ListTeamMembers(bobCtx, &pb.ListTeamMembersRequest{TeamId: team1ID})
	if err != nil || len(members.GetMembers()) != 2 {
		t.Fatalf("member ListTeamMembers = %+v err=%v", members, err)
	}

	// Before project ownership bob has no project scope at all.
	sessions, err := ctrl.ListSessions(bobCtx, &pb.ListSessionsRequest{})
	if err != nil || len(sessions.GetSessions()) != 0 {
		t.Fatalf("bob sessions before team project = %+v err=%v", sessions, err)
	}

	// Explicit project row + SetProjectTeam grants team members vrf-1 scope;
	// live sessions pick up the union without re-login.
	if _, err := ctrl.UpsertProject(adminCtx, &pb.UpsertProjectRequest{Project: &pb.Project{ProjectId: "vrf-1", Name: "VRF One"}}); err != nil {
		t.Fatalf("UpsertProject vrf-1: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-1", TeamId: team1ID}); err != nil {
		t.Fatalf("SetProjectTeam vrf-1: %v", err)
	}
	if p, ok := env.app.tokens.ValidatePrincipal(bobToken); !ok || len(p.Projects) != 1 || p.Projects[0] != "vrf-1" {
		t.Fatalf("bob live principal after team project = %+v ok=%v", p, ok)
	}
	sessions, err = ctrl.ListSessions(bobCtx, &pb.ListSessionsRequest{})
	if err != nil || len(sessions.GetSessions()) != 1 || sessions.GetSessions()[0].GetSessionId() != sid1 {
		t.Fatalf("bob sessions after team project = %+v err=%v", sessions, err)
	}
	if _, err := ctrl.CreateTask(bobCtx, &pb.CreateTaskRequest{SessionId: sid1, CapabilityId: "linux.whoami", ParamsJson: []byte("{}")}); err != nil {
		t.Fatalf("bob CreateTask after team project: %v", err)
	}
	// Non-manager member cannot reassign projects.
	if _, err := ctrl.SetProjectTeam(bobCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-1", TeamId: ""}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("member SetProjectTeam code=%v", status.Code(err))
	}

	// Second VRF/project: alice (team owner) can bring an unowned project into
	// her team, but cannot steal one owned by another team.
	sid2 := seedSecondProjectSession(t, env, "vrf-2", "listener-vrf2", "imp-vrf2")
	if _, err := ctrl.UpsertProject(adminCtx, &pb.UpsertProjectRequest{Project: &pb.Project{ProjectId: "vrf-2", Name: "VRF Two"}}); err != nil {
		t.Fatalf("UpsertProject vrf-2: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: team2ID}); err != nil {
		t.Fatalf("admin assign vrf-2 to team2: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(aliceCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: team1ID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("steal team2 project code=%v", status.Code(err))
	}
	if _, err := ctrl.SetProjectTeam(aliceCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: ""}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("release other team's project code=%v", status.Code(err))
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: ""}); err != nil {
		t.Fatalf("admin unassign vrf-2: %v", err)
	}
	// An unowned project cannot be pulled into a team by an operator who has
	// no access to it; the account admin must make the assignment.
	if _, err := ctrl.SetProjectTeam(aliceCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: team1ID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("alice claim inaccessible unowned project code=%v", status.Code(err))
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: team1ID}); err != nil {
		t.Fatalf("admin assign vrf-2 team1: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "missing-project", TeamId: team1ID}); status.Code(err) != codes.NotFound {
		t.Fatalf("SetProjectTeam missing project code=%v", status.Code(err))
	}
	_ = sid2

	// One-time invites: plaintext is returned once and only the hash is stored.
	invResp, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{
		TeamId: team1ID, OperatorId: daveOp.GetOperator().GetOperatorId(), TeamRole: "member", TtlSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("CreateTeamInvite: %v", err)
	}
	inviteToken := invResp.GetToken()
	if !strings.HasPrefix(inviteToken, "csinv_") || len(inviteToken) < 60 {
		t.Fatalf("invite token format = %q", inviteToken)
	}
	var storedHash string
	if err := db.QueryRow(`SELECT token_hash FROM team_invites WHERE invite_id = ?`, invResp.GetInvite().GetInviteId()).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == inviteToken || storedHash != hashTeamInviteToken(inviteToken) || len(storedHash) != 64 {
		t.Fatalf("invite hash storage = %q", storedHash)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'team.invite_create' AND target_id = ?`, team1ID); n != 1 {
		t.Fatalf("team.invite_create audit count = %d", n)
	}
	if _, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: bobOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.AlreadyExists {
		t.Fatalf("invite existing member code=%v", status.Code(err))
	}
	if _, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: daveOp.GetOperator().GetOperatorId(), TtlSeconds: 10}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("invite short ttl code=%v", status.Code(err))
	}

	// Invite is bound to the target operator account.
	if _, err := ctrl.AcceptTeamInvite(bobCtx, &pb.AcceptTeamInviteRequest{Token: inviteToken}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("wrong-account AcceptTeamInvite code=%v", status.Code(err))
	}
	accepted, err := ctrl.AcceptTeamInvite(daveCtx, &pb.AcceptTeamInviteRequest{Token: inviteToken})
	if err != nil || accepted.GetMember().GetOperatorId() != daveOp.GetOperator().GetOperatorId() || accepted.GetTeam().GetMemberCount() != 3 {
		t.Fatalf("AcceptTeamInvite dave = %+v err=%v", accepted, err)
	}
	if p, ok := env.app.tokens.ValidatePrincipal(daveLogin.GetAccessToken()); !ok || len(p.Projects) != 2 {
		t.Fatalf("dave live principal after accept = %+v ok=%v", p, ok)
	}
	if _, err := ctrl.AcceptTeamInvite(daveCtx, &pb.AcceptTeamInviteRequest{Token: inviteToken}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("second AcceptTeamInvite code=%v", status.Code(err))
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM outbox WHERE topic = 'team.invite_accepted' AND aggregate_id = ?`, team1ID); n != 1 {
		t.Fatalf("team.invite_accepted outbox count = %d", n)
	}

	// Revoked and expired invites are rejected; revoke is idempotent.
	// Use a fresh operator so the invite is not blocked by existing membership.
	erinOp, err := ctrl.CreateOperator(adminCtx, &pb.CreateOperatorRequest{Name: "erin", Role: "operator"})
	if err != nil {
		t.Fatalf("CreateOperator erin: %v", err)
	}
	erinLogin, _ := ctrl.Login(t.Context(), &pb.LoginRequest{Token: erinOp.GetToken()})
	erinCtx := bearerCtx(erinLogin.GetAccessToken())
	revokeInvite, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: erinOp.GetOperator().GetOperatorId(), TeamRole: "member"})
	if err != nil {
		t.Fatalf("CreateTeamInvite revoke target: %v", err)
	}
	revoked, err := ctrl.RevokeTeamInvite(aliceCtx, &pb.RevokeTeamInviteRequest{InviteId: revokeInvite.GetInvite().GetInviteId()})
	if err != nil || revoked.GetInvite().GetRevokedAt() == 0 {
		t.Fatalf("RevokeTeamInvite = %+v err=%v", revoked, err)
	}
	if _, err := ctrl.RevokeTeamInvite(aliceCtx, &pb.RevokeTeamInviteRequest{InviteId: revokeInvite.GetInvite().GetInviteId()}); err != nil {
		t.Fatalf("idempotent RevokeTeamInvite: %v", err)
	}
	if _, err := ctrl.AcceptTeamInvite(erinCtx, &pb.AcceptTeamInviteRequest{Token: revokeInvite.GetToken()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("revoked invite accept code=%v", status.Code(err))
	}
	expiredInvite, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: erinOp.GetOperator().GetOperatorId(), TeamRole: "member"})
	if err != nil {
		t.Fatalf("CreateTeamInvite expired target: %v", err)
	}
	if _, err := db.Exec(`UPDATE team_invites SET expires_at = 1 WHERE invite_id = ?`, expiredInvite.GetInvite().GetInviteId()); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.AcceptTeamInvite(erinCtx, &pb.AcceptTeamInviteRequest{Token: expiredInvite.GetToken()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expired invite accept code=%v", status.Code(err))
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM team_invites WHERE invite_id = ?`, expiredInvite.GetInvite().GetInviteId()); n != 1 {
		t.Fatalf("expired invite row missing")
	}

	// Member removal immediately shrinks the live session scope.
	if _, err := ctrl.RemoveTeamMember(aliceCtx, &pb.RemoveTeamMemberRequest{TeamId: team1ID, OperatorId: bobOp.GetOperator().GetOperatorId()}); err != nil {
		t.Fatalf("RemoveTeamMember bob: %v", err)
	}
	if p, ok := env.app.tokens.ValidatePrincipal(bobToken); !ok || len(p.Projects) != 0 {
		t.Fatalf("bob live principal after removal = %+v ok=%v", p, ok)
	}
	if sessions, err := ctrl.ListSessions(bobCtx, &pb.ListSessionsRequest{}); err != nil || len(sessions.GetSessions()) != 0 {
		t.Fatalf("bob sessions after removal = %+v err=%v", sessions, err)
	}

	// Archived teams accept no new members/invites/assignments; deleting a
	// team with projects is blocked until projects are detached.
	archived, err := ctrl.UpdateTeam(aliceCtx, &pb.UpdateTeamRequest{TeamId: team1ID, Status: "ARCHIVED"})
	if err != nil || archived.GetTeam().GetStatus() != "ARCHIVED" {
		t.Fatalf("archive team = %+v err=%v", archived, err)
	}
	if _, err := ctrl.AddTeamMember(aliceCtx, &pb.AddTeamMemberRequest{TeamId: team1ID, OperatorId: erinOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("AddTeamMember archived team code=%v", status.Code(err))
	}
	if _, err := ctrl.CreateTeamInvite(aliceCtx, &pb.CreateTeamInviteRequest{TeamId: team1ID, OperatorId: erinOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateTeamInvite archived team code=%v", status.Code(err))
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: ""}); err != nil {
		t.Fatalf("unassign vrf-2: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-2", TeamId: team1ID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("assign to archived team code=%v", status.Code(err))
	}
	if _, err := ctrl.DeleteTeam(aliceCtx, &pb.DeleteTeamRequest{TeamId: team1ID}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteTeam with project code=%v", status.Code(err))
	}
	if _, err := ctrl.SetProjectTeam(aliceCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-1", TeamId: ""}); err != nil {
		t.Fatalf("unassign vrf-1: %v", err)
	}
	if p, ok := env.app.tokens.ValidatePrincipal(daveLogin.GetAccessToken()); !ok || len(p.Projects) != 0 {
		t.Fatalf("dave live principal after unassign = %+v ok=%v", p, ok)
	}
	if _, err := ctrl.DeleteTeam(aliceCtx, &pb.DeleteTeamRequest{TeamId: team1ID}); err != nil {
		t.Fatalf("DeleteTeam: %v", err)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM team_members WHERE team_id = ?`, team1ID); n != 0 {
		t.Fatalf("team members left after delete = %d", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM team_invites WHERE team_id = ?`, team1ID); n != 0 {
		t.Fatalf("team invites left after delete = %d", n)
	}
	if n, _ := queryCount(db, `SELECT COUNT(1) FROM audit_ledger WHERE action = 'team.delete' AND target_id = ?`, team1ID); n != 1 {
		t.Fatalf("team.delete audit count = %d", n)
	}

	// Team owner-only delete: bob admin role in team2 cannot delete it.
	if _, err := ctrl.AddTeamMember(adminCtx, &pb.AddTeamMemberRequest{TeamId: team2ID, OperatorId: bobOp.GetOperator().GetOperatorId(), TeamRole: "admin"}); err != nil {
		t.Fatalf("admin AddTeamMember team2 bob: %v", err)
	}
	if _, err := ctrl.DeleteTeam(bobCtx, &pb.DeleteTeamRequest{TeamId: team2ID}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("team admin DeleteTeam code=%v", status.Code(err))
	}
	if _, err := ctrl.UpdateTeam(bobCtx, &pb.UpdateTeamRequest{TeamId: team2ID, Name: "Team B2"}); err != nil {
		t.Fatalf("team admin UpdateTeam: %v", err)
	}
	if _, err := ctrl.AddTeamMember(bobCtx, &pb.AddTeamMemberRequest{TeamId: team2ID, OperatorId: carolOp.GetOperator().GetOperatorId(), TeamRole: "owner"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("team admin grant owner code=%v", status.Code(err))
	}

	// RBAC matrix and mTLS/MCP boundaries for the new RPCs.
	if controlAccountMethodAllowed(roleOperator, "CreateTeam") != true {
		t.Fatal("operator account should be allowed CreateTeam (ownership checked in handler)")
	}
	for _, method := range []string{"CreateTeam", "UpdateTeam", "DeleteTeam", "AddTeamMember", "UpdateTeamMember", "RemoveTeamMember", "CreateTeamInvite", "RevokeTeamInvite", "AcceptTeamInvite", "SetProjectTeam"} {
		if controlAccountMethodAllowed(roleAuditor, method) {
			t.Errorf("auditor account unexpectedly allowed %s", method)
		}
	}
	for _, method := range []string{"ListTeams", "ListTeamMembers", "ListTeamInvites"} {
		if !controlAccountMethodAllowed(roleAuditor, method) {
			t.Errorf("auditor account denied read method %s", method)
		}
		if controlRoleAllowed("mcp", controlServicePrefix+method) {
			t.Errorf("mcp role unexpectedly allowed %s", method)
		}
	}
	if controlRoleAllowed("operator", controlServicePrefix+"CreateTeam") != true {
		t.Fatal("mTLS operator role should be allowed CreateTeam")
	}
	if _, err := ctrl.CreateTeam(carolCtxForTest(t, ctrl, carolOp.GetToken()), &pb.CreateTeamRequest{Name: "auditor-direct"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("auditor direct CreateTeam code=%v", status.Code(err))
	}

	// Connect-JSON Web bridge: scoped list and auditor write denial.
	connect := func(method, token, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/cyberstrike.v1.ControlService/"+method, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		return rec
	}
	rec := connect("ListTeams", aliceLogin.GetAccessToken(), "{}")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Team B2") || strings.Contains(rec.Body.String(), team2ID) {
		t.Fatalf("alice Web ListTeams status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = connect("ListTeams", adminLogin.GetAccessToken(), "{}")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), team2ID) {
		t.Fatalf("admin Web ListTeams status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := connect("CreateTeam", carolLogin.GetAccessToken(), `{"name":"auditor-team"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("auditor Web CreateTeam status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Web projects endpoint includes teamId after
	// admin assigns a project to team2 (bob is admin member there).
	if _, err := ctrl.UpsertProject(adminCtx, &pb.UpsertProjectRequest{Project: &pb.Project{ProjectId: "vrf-3", Name: "VRF Three"}}); err != nil {
		t.Fatalf("UpsertProject vrf-3: %v", err)
	}
	if _, err := ctrl.SetProjectTeam(adminCtx, &pb.SetProjectTeamRequest{ProjectId: "vrf-3", TeamId: team2ID}); err != nil {
		t.Fatalf("assign vrf-3 team2: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/web/projects", nil)
	req.Header.Set("Authorization", "Bearer "+adminLogin.GetAccessToken())
	recW := httptest.NewRecorder()
	env.web.handler().ServeHTTP(recW, req)
	if recW.Code != http.StatusOK {
		t.Fatalf("GET web projects status=%d body=%s", recW.Code, recW.Body.String())
	}
	var projResp struct {
		Projects []map[string]any `json:"projects"`
	}
	if err := json.Unmarshal(recW.Body.Bytes(), &projResp); err != nil {
		t.Fatal(err)
	}
	foundTeam := false
	for _, p := range projResp.Projects {
		if p["projectId"] == "vrf-3" && p["teamId"] == team2ID {
			foundTeam = true
		}
	}
	if !foundTeam {
		t.Fatalf("web projects missing teamId: %s", recW.Body.String())
	}
	// Directly calling protected handlers as a non-admin member is still safe.
	if _, err := ctrl.DeleteOperator(bobCtx, &pb.DeleteOperatorRequest{OperatorId: aliceOp.GetOperator().GetOperatorId()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("operator DeleteOperator code=%v", status.Code(err))
	}
}

func carolCtxForTest(t *testing.T, ctrl *ControlServer, token string) context.Context {
	t.Helper()
	resp, err := ctrl.Login(t.Context(), &pb.LoginRequest{Token: token})
	if err != nil {
		t.Fatalf("Login auditor: %v", err)
	}
	return bearerCtx(resp.GetAccessToken())
}

func queryCount(db *sql.DB, query string, args ...any) (int, error) {
	var n int
	err := db.QueryRow(query, args...).Scan(&n)
	return n, err
}
