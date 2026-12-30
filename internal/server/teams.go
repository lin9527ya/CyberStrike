package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	teamStatusActive   = "ACTIVE"
	teamStatusArchived = "ARCHIVED"

	teamRoleOwner  = "owner"
	teamRoleAdmin  = "admin"
	teamRoleMember = "member"

	teamInviteTokenPrefix = "csinv_"
	defaultTeamInviteTTL  = 24 * time.Hour
	minTeamInviteTTL      = 5 * time.Minute
	maxTeamInviteTTL      = 7 * 24 * time.Hour
)

func normalizeTeamName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("team name required")
	}
	if utf8.RuneCountInString(name) > 128 {
		return "", errors.New("team name too long (max 128)")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("team name contains control characters")
		}
	}
	return name, nil
}

func normalizeTeamDescription(raw string) (string, error) {
	desc := strings.TrimSpace(raw)
	if utf8.RuneCountInString(desc) > 512 {
		return "", errors.New("team description too long (max 512)")
	}
	for _, r := range desc {
		if r == 0 || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return "", errors.New("team description contains control characters")
		}
	}
	return desc, nil
}

func normalizeTeamRole(raw string) (string, error) {
	role := strings.ToLower(strings.TrimSpace(raw))
	if role == "" {
		return teamRoleMember, nil
	}
	switch role {
	case teamRoleOwner, teamRoleAdmin, teamRoleMember:
		return role, nil
	default:
		return "", fmt.Errorf("team_role must be owner, admin or member")
	}
}

func normalizeTeamStatus(raw string) (string, error) {
	st := strings.ToUpper(strings.TrimSpace(raw))
	switch st {
	case teamStatusActive, teamStatusArchived:
		return st, nil
	default:
		return "", errors.New("status must be ACTIVE or ARCHIVED")
	}
}

func generateTeamInviteToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return teamInviteTokenPrefix + hex.EncodeToString(raw[:]), nil
}

func teamRPCError(err error) error {
	if st, ok := status.FromError(err); ok {
		return st.Err()
	}
	return status.Error(codes.Internal, err.Error())
}

func appendTeamAudit(ctx context.Context, tx *sql.Tx, actorID, action, topic, aggregateType, aggregateID string, detail map[string]any, now int64) error {
	traceID := csid.New()
	raw, _ := json.Marshal(detail)
	if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, action, aggregateType, aggregateID, raw, now); err != nil {
		return err
	}
	if topic != "" {
		if _, err := store.AppendOutbox(ctx, tx, topic, aggregateType, aggregateID, traceID, raw, now); err != nil {
			return err
		}
	}
	return nil
}

// teamPrivileged reports whether the caller has account-admin-level access to
// every team. Named operator accounts are restricted to their memberships;
// legacy wildcard test sessions and mTLS operator principals keep full access.
func teamPrivileged(p tokenPrincipal) bool {
	if strings.EqualFold(p.Role, roleAdmin) {
		return true
	}
	if strings.EqualFold(p.Role, roleOperator) && p.OperatorID == "" {
		all, _ := p.projectScope()
		return all
	}
	return false
}

// teamMutationAllowed rejects read-only account roles at the handler boundary
// even when a caller bypasses the gRPC/Web RBAC interceptors.
func teamMutationAllowed(p tokenPrincipal) bool {
	return teamPrivileged(p) || strings.EqualFold(p.Role, roleOperator)
}

func (c *ControlServer) teamActor(ctx context.Context) (tokenPrincipal, string) {
	p := c.effectiveAccountPrincipal(ctx)
	actorID := strings.TrimSpace(p.Operator)
	if actorID == "" {
		actorID = "admin"
	}
	return p, actorID
}

const teamSelectCols = `t.team_id, t.name, t.description, t.status, t.created_by, t.created_at, t.updated_at,
	(SELECT COUNT(1) FROM team_members m WHERE m.team_id = t.team_id),
	(SELECT COUNT(1) FROM projects p WHERE p.team_id = t.team_id)`

func scanTeam(row interface{ Scan(...any) error }) (*pb.Team, error) {
	var t pb.Team
	if err := row.Scan(&t.TeamId, &t.Name, &t.Description, &t.Status, &t.CreatedBy,
		&t.CreatedAt, &t.UpdatedAt, &t.MemberCount, &t.ProjectCount); err != nil {
		return nil, err
	}
	return &t, nil
}

func (c *ControlServer) teamCallerRole(ctx context.Context, teamID, operatorID string) (string, error) {
	if operatorID == "" {
		return "", nil
	}
	var role string
	err := c.app.store.DB().QueryRowContext(ctx,
		`SELECT team_role FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return role, nil
}

func (c *ControlServer) loadTeam(ctx context.Context, teamID string, p tokenPrincipal) (*pb.Team, string, error) {
	team, err := scanTeam(c.app.store.DB().QueryRowContext(ctx,
		`SELECT `+teamSelectCols+` FROM teams t WHERE t.team_id = ?`, teamID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", status.Error(codes.NotFound, "team not found")
	}
	if err != nil {
		return nil, "", status.Error(codes.Internal, err.Error())
	}
	role, err := c.teamCallerRole(ctx, teamID, p.OperatorID)
	if err != nil {
		return nil, "", status.Error(codes.Internal, err.Error())
	}
	team.CallerRole = role
	return team, role, nil
}

// requireTeamView ensures the caller may inspect the team (account admin or
// any team member) and returns the loaded team plus caller's membership role.
func (c *ControlServer) requireTeamView(ctx context.Context, p tokenPrincipal, teamID string) (*pb.Team, string, error) {
	team, role, err := c.loadTeam(ctx, teamID, p)
	if err != nil {
		return nil, "", err
	}
	if !teamPrivileged(p) && role == "" {
		return nil, "", status.Errorf(codes.PermissionDenied, "operator is not a member of team %q", teamID)
	}
	return team, role, nil
}

// requireTeamManage ensures the caller is an account admin or team owner/admin.
func (c *ControlServer) requireTeamManage(ctx context.Context, p tokenPrincipal, teamID string) (*pb.Team, string, error) {
	team, role, err := c.requireTeamView(ctx, p, teamID)
	if err != nil {
		return nil, "", err
	}
	if !teamPrivileged(p) && role != teamRoleOwner && role != teamRoleAdmin {
		return nil, "", status.Error(codes.PermissionDenied, "team owner or admin role required")
	}
	return team, role, nil
}

func (c *ControlServer) canAssignTeamOwner(p tokenPrincipal, callerTeamRole string) bool {
	return teamPrivileged(p) || callerTeamRole == teamRoleOwner
}

// resolveOperatorProjects returns the effective project scope for a named
// account: its direct projects union projects owned by any team it belongs to.
// A wildcard direct scope remains wildcard.
func (c *ControlServer) resolveOperatorProjects(ctx context.Context, acct operatorAccount) ([]string, error) {
	set := map[string]bool{}
	for _, raw := range acct.Projects {
		id := strings.TrimSpace(raw)
		if id == "*" {
			return []string{"*"}, nil
		}
		if id != "" {
			set[id] = true
		}
	}
	if acct.OperatorID != "" && c.app != nil && c.app.store != nil {
		rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT DISTINCT p.project_id FROM projects p
JOIN team_members m ON m.team_id = p.team_id
WHERE m.operator_id = ? AND p.team_id != ''`, acct.OperatorID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			if strings.TrimSpace(id) != "" {
				set[id] = true
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// refreshOperatorScope recomputes the resolved project union for an operator
// and pushes it into every live session of that account.
func (c *ControlServer) refreshOperatorScope(ctx context.Context, operatorID string) {
	if operatorID == "" || c.app == nil || c.app.tokens == nil {
		return
	}
	acct, err := scanOperator(c.app.store.DB().QueryRowContext(ctx, `SELECT `+operatorCols+` FROM operators WHERE operator_id = ?`, operatorID))
	if errors.Is(err, sql.ErrNoRows) {
		c.app.tokens.RevokeOperator(operatorID)
		return
	}
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("refresh operator scope: load account failed", "operator_id", operatorID, "err", err)
		}
		return
	}
	if !strings.EqualFold(acct.Status, "ACTIVE") {
		c.app.tokens.RevokeOperator(operatorID)
		return
	}
	projects, err := c.resolveOperatorProjects(ctx, acct)
	if err != nil {
		if c.logger != nil {
			c.logger.Warn("refresh operator scope: resolve projects failed", "operator_id", operatorID, "err", err)
		}
		return
	}
	c.app.tokens.SetProjects(operatorID, projects)
}

func (c *ControlServer) teamMemberIDs(ctx context.Context, teamID string) []string {
	if strings.TrimSpace(teamID) == "" {
		return nil
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `SELECT operator_id FROM team_members WHERE team_id = ?`, teamID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			out = append(out, id)
		}
	}
	return out
}

func (c *ControlServer) refreshOperators(ctx context.Context, operatorIDs []string) {
	seen := map[string]bool{}
	for _, id := range operatorIDs {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		c.refreshOperatorScope(ctx, id)
	}
}

func (c *ControlServer) refreshTeamOperators(ctx context.Context, teamID string) {
	c.refreshOperators(ctx, c.teamMemberIDs(ctx, teamID))
}

func (c *ControlServer) loadTeamMember(ctx context.Context, teamID, operatorID string) (*pb.TeamMember, error) {
	var m pb.TeamMember
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT m.team_id, m.operator_id, COALESCE(o.name, ''), m.team_role, m.added_by, m.added_at
FROM team_members m LEFT JOIN operators o ON o.operator_id = m.operator_id
WHERE m.team_id = ? AND m.operator_id = ?`, teamID, operatorID).
		Scan(&m.TeamId, &m.OperatorId, &m.OperatorName, &m.TeamRole, &m.AddedBy, &m.AddedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "team member not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &m, nil
}

func (c *ControlServer) loadTeamInvite(ctx context.Context, inviteID string) (*pb.TeamInvite, error) {
	var inv pb.TeamInvite
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT i.invite_id, i.team_id, i.operator_id, COALESCE(o.name, ''), i.team_role,
       i.expires_at, i.created_by, i.created_at, i.accepted_at, i.revoked_at
FROM team_invites i LEFT JOIN operators o ON o.operator_id = i.operator_id
WHERE i.invite_id = ?`, inviteID).
		Scan(&inv.InviteId, &inv.TeamId, &inv.OperatorId, &inv.OperatorName, &inv.TeamRole,
			&inv.ExpiresAt, &inv.CreatedBy, &inv.CreatedAt, &inv.AcceptedAt, &inv.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "team invite not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &inv, nil
}

// --- team RPCs --------------------------------------------------------------

func (c *ControlServer) CreateTeam(ctx context.Context, req *pb.CreateTeamRequest) (*pb.CreateTeamResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to create teams")
	}
	name, err := normalizeTeamName(req.GetName())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	desc, err := normalizeTeamDescription(req.GetDescription())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	now := c.now().UTC().UnixMilli()
	teamID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO teams (team_id, name, description, status, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`, teamID, name, desc, teamStatusActive, actorID, now, now); err != nil {
			return err
		}
		if p.OperatorID != "" && !p.Bootstrap {
			if _, err := tx.ExecContext(ctx, `
INSERT INTO team_members (team_id, operator_id, team_role, added_by, added_at)
VALUES (?, ?, ?, ?, ?)`, teamID, p.OperatorID, teamRoleOwner, actorID, now); err != nil {
				return err
			}
		}
		return appendTeamAudit(ctx, tx, actorID, "team.create", "team.created", "team", teamID,
			map[string]any{"team_id": teamID, "name": name}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	team, _, err := c.loadTeam(ctx, teamID, p)
	if err != nil {
		return nil, err
	}
	return &pb.CreateTeamResponse{Team: team}, nil
}

func (c *ControlServer) ListTeams(ctx context.Context, _ *pb.ListTeamsRequest) (*pb.ListTeamsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	privileged := teamPrivileged(p)
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT `+teamSelectCols+`,
       COALESCE((SELECT m.team_role FROM team_members m WHERE m.team_id = t.team_id AND m.operator_id = ?), '')
FROM teams t ORDER BY t.created_at, t.team_id`, p.OperatorID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListTeamsResponse{}
	for rows.Next() {
		var t pb.Team
		if err := rows.Scan(&t.TeamId, &t.Name, &t.Description, &t.Status, &t.CreatedBy,
			&t.CreatedAt, &t.UpdatedAt, &t.MemberCount, &t.ProjectCount, &t.CallerRole); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if !privileged && t.CallerRole == "" {
			continue
		}
		resp.Teams = append(resp.Teams, &t)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) UpdateTeam(ctx context.Context, req *pb.UpdateTeamRequest) (*pb.UpdateTeamResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	if teamID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id required")
	}
	existing, _, err := c.requireTeamManage(ctx, p, teamID)
	if err != nil {
		return nil, err
	}
	name := existing.GetName()
	if n := strings.TrimSpace(req.GetName()); n != "" {
		name, err = normalizeTeamName(n)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	desc := existing.GetDescription()
	if req.GetDescriptionSet() {
		desc, err = normalizeTeamDescription(req.GetDescription())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	statusValue := existing.GetStatus()
	if s := strings.TrimSpace(req.GetStatus()); s != "" {
		statusValue, err = normalizeTeamStatus(s)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE teams SET name = ?, description = ?, status = ?, updated_at = ? WHERE team_id = ?`,
			name, desc, statusValue, now, teamID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return status.Error(codes.NotFound, "team not found")
		}
		return appendTeamAudit(ctx, tx, actorID, "team.update", "team.updated", "team", teamID,
			map[string]any{"team_id": teamID, "name": name, "description": desc, "status": statusValue}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	team, _, err := c.loadTeam(ctx, teamID, p)
	if err != nil {
		return nil, err
	}
	return &pb.UpdateTeamResponse{Team: team}, nil
}

func (c *ControlServer) DeleteTeam(ctx context.Context, req *pb.DeleteTeamRequest) (*pb.DeleteTeamResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	if teamID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id required")
	}
	_, role, err := c.requireTeamView(ctx, p, teamID)
	if err != nil {
		return nil, err
	}
	if !teamPrivileged(p) && role != teamRoleOwner {
		return nil, status.Error(codes.PermissionDenied, "team owner or account admin required to delete a team")
	}
	members := c.teamMemberIDs(ctx, teamID)
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var projects int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM projects WHERE team_id = ?`, teamID).Scan(&projects); err != nil {
			return err
		}
		if projects > 0 {
			return status.Errorf(codes.FailedPrecondition, "team still owns %d project(s); detach projects before deleting", projects)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM team_invites WHERE team_id = ?`, teamID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM team_members WHERE team_id = ?`, teamID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM teams WHERE team_id = ?`, teamID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return status.Error(codes.NotFound, "team not found")
		}
		return appendTeamAudit(ctx, tx, actorID, "team.delete", "team.deleted", "team", teamID,
			map[string]any{"team_id": teamID}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperators(ctx, members)
	return &pb.DeleteTeamResponse{}, nil
}

func (c *ControlServer) ListTeamMembers(ctx context.Context, req *pb.ListTeamMembersRequest) (*pb.ListTeamMembersResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	teamID := strings.TrimSpace(req.GetTeamId())
	if teamID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id required")
	}
	if _, _, err := c.requireTeamView(ctx, p, teamID); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT m.team_id, m.operator_id, COALESCE(o.name, ''), m.team_role, m.added_by, m.added_at
FROM team_members m LEFT JOIN operators o ON o.operator_id = m.operator_id
WHERE m.team_id = ? ORDER BY m.added_at, m.operator_id`, teamID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListTeamMembersResponse{}
	for rows.Next() {
		var m pb.TeamMember
		if err := rows.Scan(&m.TeamId, &m.OperatorId, &m.OperatorName, &m.TeamRole, &m.AddedBy, &m.AddedAt); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Members = append(resp.Members, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) AddTeamMember(ctx context.Context, req *pb.AddTeamMemberRequest) (*pb.AddTeamMemberResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	operatorID := strings.TrimSpace(req.GetOperatorId())
	if teamID == "" || operatorID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id and operator_id required")
	}
	team, callerRole, err := c.requireTeamManage(ctx, p, teamID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(team.GetStatus(), teamStatusActive) {
		return nil, status.Error(codes.FailedPrecondition, "team is archived")
	}
	role, err := normalizeTeamRole(req.GetTeamRole())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if role == teamRoleOwner && !c.canAssignTeamOwner(p, callerRole) {
		return nil, status.Error(codes.PermissionDenied, "team owner or account admin required to grant owner role")
	}
	target, err := c.loadOperatorByID(ctx, operatorID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if target == nil {
		return nil, status.Error(codes.NotFound, "operator not found")
	}
	if !strings.EqualFold(target.Status, "ACTIVE") {
		return nil, status.Error(codes.FailedPrecondition, "operator account is disabled")
	}
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var dup int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return status.Error(codes.AlreadyExists, "operator is already a team member")
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO team_members (team_id, operator_id, team_role, added_by, added_at)
VALUES (?, ?, ?, ?, ?)`, teamID, operatorID, role, actorID, now); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.member_add", "team.member_added", "team", teamID,
			map[string]any{"team_id": teamID, "operator_id": operatorID, "team_role": role}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperatorScope(ctx, operatorID)
	member, err := c.loadTeamMember(ctx, teamID, operatorID)
	if err != nil {
		return nil, err
	}
	return &pb.AddTeamMemberResponse{Member: member}, nil
}

func (c *ControlServer) UpdateTeamMember(ctx context.Context, req *pb.UpdateTeamMemberRequest) (*pb.UpdateTeamMemberResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	operatorID := strings.TrimSpace(req.GetOperatorId())
	if teamID == "" || operatorID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id and operator_id required")
	}
	_, callerRole, err := c.requireTeamManage(ctx, p, teamID)
	if err != nil {
		return nil, err
	}
	role, err := normalizeTeamRole(req.GetTeamRole())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if role == teamRoleOwner && !c.canAssignTeamOwner(p, callerRole) {
		return nil, status.Error(codes.PermissionDenied, "team owner or account admin required to grant owner role")
	}
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT team_role FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID).Scan(&current); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return status.Error(codes.NotFound, "team member not found")
			}
			return err
		}
		if current == role {
			return nil
		}
		if current == teamRoleOwner && role != teamRoleOwner {
			var owners int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM team_members WHERE team_id = ? AND team_role = ? AND operator_id != ?`,
				teamID, teamRoleOwner, operatorID).Scan(&owners); err != nil {
				return err
			}
			if owners == 0 {
				return status.Error(codes.FailedPrecondition, "cannot demote the last team owner")
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE team_members SET team_role = ? WHERE team_id = ? AND operator_id = ?`, role, teamID, operatorID); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.member_update", "team.member_updated", "team", teamID,
			map[string]any{"team_id": teamID, "operator_id": operatorID, "team_role": role, "previous_role": current}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperatorScope(ctx, operatorID)
	member, err := c.loadTeamMember(ctx, teamID, operatorID)
	if err != nil {
		return nil, err
	}
	return &pb.UpdateTeamMemberResponse{Member: member}, nil
}

func (c *ControlServer) RemoveTeamMember(ctx context.Context, req *pb.RemoveTeamMemberRequest) (*pb.RemoveTeamMemberResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	operatorID := strings.TrimSpace(req.GetOperatorId())
	if teamID == "" || operatorID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id and operator_id required")
	}
	if _, _, err := c.requireTeamManage(ctx, p, teamID); err != nil {
		return nil, err
	}
	now := c.now().UTC().UnixMilli()
	err := c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT team_role FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID).Scan(&current); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return status.Error(codes.NotFound, "team member not found")
			}
			return err
		}
		if current == teamRoleOwner {
			var owners int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM team_members WHERE team_id = ? AND team_role = ? AND operator_id != ?`,
				teamID, teamRoleOwner, operatorID).Scan(&owners); err != nil {
				return err
			}
			if owners == 0 {
				return status.Error(codes.FailedPrecondition, "cannot remove the last team owner")
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.member_remove", "team.member_removed", "team", teamID,
			map[string]any{"team_id": teamID, "operator_id": operatorID, "previous_role": current}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperatorScope(ctx, operatorID)
	return &pb.RemoveTeamMemberResponse{}, nil
}

func (c *ControlServer) CreateTeamInvite(ctx context.Context, req *pb.CreateTeamInviteRequest) (*pb.CreateTeamInviteResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	operatorID := strings.TrimSpace(req.GetOperatorId())
	if teamID == "" || operatorID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id and operator_id required")
	}
	team, callerRole, err := c.requireTeamManage(ctx, p, teamID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(team.GetStatus(), teamStatusActive) {
		return nil, status.Error(codes.FailedPrecondition, "team is archived")
	}
	role, err := normalizeTeamRole(req.GetTeamRole())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if role == teamRoleOwner && !c.canAssignTeamOwner(p, callerRole) {
		return nil, status.Error(codes.PermissionDenied, "team owner or account admin required to invite as owner")
	}
	ttl := time.Duration(req.GetTtlSeconds()) * time.Second
	if ttl == 0 {
		ttl = defaultTeamInviteTTL
	}
	if ttl < minTeamInviteTTL || ttl > maxTeamInviteTTL {
		return nil, status.Errorf(codes.InvalidArgument, "ttl_seconds must be between %d and %d", int(minTeamInviteTTL.Seconds()), int(maxTeamInviteTTL.Seconds()))
	}
	target, err := c.loadOperatorByID(ctx, operatorID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if target == nil {
		return nil, status.Error(codes.NotFound, "operator not found")
	}
	if !strings.EqualFold(target.Status, "ACTIVE") {
		return nil, status.Error(codes.FailedPrecondition, "operator account is disabled")
	}
	var existingMembers int
	if err := c.app.store.DB().QueryRowContext(ctx,
		`SELECT COUNT(1) FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, operatorID).Scan(&existingMembers); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existingMembers > 0 {
		return nil, status.Error(codes.AlreadyExists, "operator is already a team member")
	}
	token, err := generateTeamInviteToken()
	if err != nil {
		return nil, status.Error(codes.Internal, "generate invite token failed")
	}
	now := c.now().UTC().UnixMilli()
	expiresAt := now + ttl.Milliseconds()
	inviteID := csid.New()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO team_invites (invite_id, team_id, operator_id, team_role, token_hash, expires_at, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, inviteID, teamID, operatorID, role, hashTeamInviteToken(token), expiresAt, actorID, now); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.invite_create", "team.invite_created", "team", teamID,
			map[string]any{"team_id": teamID, "invite_id": inviteID, "operator_id": operatorID, "team_role": role, "expires_at": expiresAt}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	invite, err := c.loadTeamInvite(ctx, inviteID)
	if err != nil {
		return nil, err
	}
	return &pb.CreateTeamInviteResponse{Invite: invite, Token: token}, nil
}

func hashTeamInviteToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (c *ControlServer) ListTeamInvites(ctx context.Context, req *pb.ListTeamInvitesRequest) (*pb.ListTeamInvitesResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p := c.effectiveAccountPrincipal(ctx)
	teamID := strings.TrimSpace(req.GetTeamId())
	if teamID == "" {
		return nil, status.Error(codes.InvalidArgument, "team_id required")
	}
	if _, _, err := c.requireTeamView(ctx, p, teamID); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT i.invite_id, i.team_id, i.operator_id, COALESCE(o.name, ''), i.team_role,
       i.expires_at, i.created_by, i.created_at, i.accepted_at, i.revoked_at
FROM team_invites i LEFT JOIN operators o ON o.operator_id = i.operator_id
WHERE i.team_id = ? ORDER BY i.created_at DESC, i.invite_id`, teamID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListTeamInvitesResponse{}
	for rows.Next() {
		var inv pb.TeamInvite
		if err := rows.Scan(&inv.InviteId, &inv.TeamId, &inv.OperatorId, &inv.OperatorName, &inv.TeamRole,
			&inv.ExpiresAt, &inv.CreatedBy, &inv.CreatedAt, &inv.AcceptedAt, &inv.RevokedAt); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		resp.Invites = append(resp.Invites, &inv)
	}
	if err := rows.Err(); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (c *ControlServer) RevokeTeamInvite(ctx context.Context, req *pb.RevokeTeamInviteRequest) (*pb.RevokeTeamInviteResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	inviteID := strings.TrimSpace(req.GetInviteId())
	if inviteID == "" {
		return nil, status.Error(codes.InvalidArgument, "invite_id required")
	}
	existing, err := c.loadTeamInvite(ctx, inviteID)
	if err != nil {
		return nil, err
	}
	if _, _, err := c.requireTeamManage(ctx, p, existing.GetTeamId()); err != nil {
		return nil, err
	}
	if existing.GetAcceptedAt() > 0 {
		return nil, status.Error(codes.FailedPrecondition, "invite already accepted")
	}
	if existing.GetRevokedAt() > 0 {
		return &pb.RevokeTeamInviteResponse{Invite: existing}, nil
	}
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE team_invites SET revoked_at = ? WHERE invite_id = ? AND accepted_at = 0 AND revoked_at = 0`, now, inviteID); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.invite_revoke", "team.invite_revoked", "team", existing.GetTeamId(),
			map[string]any{"team_id": existing.GetTeamId(), "invite_id": inviteID, "operator_id": existing.GetOperatorId()}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	invite, err := c.loadTeamInvite(ctx, inviteID)
	if err != nil {
		return nil, err
	}
	return &pb.RevokeTeamInviteResponse{Invite: invite}, nil
}

func (c *ControlServer) AcceptTeamInvite(ctx context.Context, req *pb.AcceptTeamInviteRequest) (*pb.AcceptTeamInviteResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	token := strings.TrimSpace(req.GetToken())
	if token == "" {
		return nil, status.Error(codes.InvalidArgument, "token required")
	}
	if p.OperatorID == "" || p.Bootstrap {
		return nil, status.Error(codes.PermissionDenied, "named operator account required to accept an invite")
	}
	inviteID := ""
	var teamID, operatorID, teamRole, createdBy string
	var expiresAt, acceptedAt, revokedAt int64
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT invite_id, team_id, operator_id, team_role, created_by, expires_at, accepted_at, revoked_at
FROM team_invites WHERE token_hash = ?`, hashTeamInviteToken(token)).
		Scan(&inviteID, &teamID, &operatorID, &teamRole, &createdBy, &expiresAt, &acceptedAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "team invite not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if operatorID != p.OperatorID {
		return nil, status.Error(codes.PermissionDenied, "invite is bound to a different operator account")
	}
	if acceptedAt > 0 {
		return nil, status.Error(codes.FailedPrecondition, "invite already accepted")
	}
	if revokedAt > 0 {
		return nil, status.Error(codes.FailedPrecondition, "invite was revoked")
	}
	now := c.now().UTC().UnixMilli()
	if expiresAt <= now {
		return nil, status.Error(codes.FailedPrecondition, "invite expired")
	}
	team, _, err := c.loadTeam(ctx, teamID, p)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(team.GetStatus(), teamStatusActive) {
		return nil, status.Error(codes.FailedPrecondition, "team is archived")
	}
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var members int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM team_members WHERE team_id = ? AND operator_id = ?`, teamID, p.OperatorID).Scan(&members); err != nil {
			return err
		}
		if members > 0 {
			return status.Error(codes.FailedPrecondition, "operator is already a team member")
		}
		res, err := tx.ExecContext(ctx, `
UPDATE team_invites SET accepted_at = ? WHERE invite_id = ? AND accepted_at = 0 AND revoked_at = 0`, now, inviteID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return status.Error(codes.FailedPrecondition, "invite is no longer valid")
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO team_members (team_id, operator_id, team_role, added_by, added_at)
VALUES (?, ?, ?, ?, ?)`, teamID, p.OperatorID, teamRole, createdBy, now); err != nil {
			return err
		}
		if err := appendTeamAudit(ctx, tx, actorID, "team.invite_accept", "team.invite_accepted", "team", teamID,
			map[string]any{"team_id": teamID, "invite_id": inviteID, "operator_id": p.OperatorID, "team_role": teamRole}, now); err != nil {
			return err
		}
		return appendTeamAudit(ctx, tx, actorID, "team.member_add", "team.member_added", "team", teamID,
			map[string]any{"team_id": teamID, "operator_id": p.OperatorID, "team_role": teamRole, "via_invite": inviteID}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperatorScope(ctx, p.OperatorID)
	member, err := c.loadTeamMember(ctx, teamID, p.OperatorID)
	if err != nil {
		return nil, err
	}
	updatedTeam, _, err := c.loadTeam(ctx, teamID, p)
	if err != nil {
		return nil, err
	}
	return &pb.AcceptTeamInviteResponse{Member: member, Team: updatedTeam}, nil
}

// SetProjectTeam assigns a project to a team (or clears the assignment when
// team_id is empty). Account admins may assign any project; team owners/admins
// may only move projects they manage into/out of teams they manage.
func (c *ControlServer) SetProjectTeam(ctx context.Context, req *pb.SetProjectTeamRequest) (*pb.SetProjectTeamResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	p, actorID := c.teamActor(ctx)
	if !teamMutationAllowed(p) {
		return nil, status.Error(codes.PermissionDenied, "account role is not permitted to modify teams")
	}
	projectID := strings.TrimSpace(req.GetProjectId())
	if err := validateProjectID(projectID); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	teamID := strings.TrimSpace(req.GetTeamId())
	existing, err := c.loadProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if existing == nil {
		return nil, status.Error(codes.NotFound, "project not found; create the project workspace first")
	}
	if teamID != "" {
		team, _, err := c.loadTeam(ctx, teamID, p)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(team.GetStatus(), teamStatusActive) {
			return nil, status.Error(codes.FailedPrecondition, "target team is archived")
		}
	}
	oldTeamID := existing.GetTeamId()
	privileged := teamPrivileged(p)
	if oldTeamID == teamID {
		// Keep the no-op path from becoming an unauthorized project metadata probe.
		if !privileged {
			allowed := c.projectAllowed(ctx, projectID)
			if !allowed && oldTeamID != "" && p.OperatorID != "" {
				if role, err := c.teamCallerRole(ctx, oldTeamID, p.OperatorID); err == nil {
					allowed = role == teamRoleOwner || role == teamRoleAdmin
				}
			}
			if !allowed {
				return nil, status.Error(codes.PermissionDenied, "operator is not assigned to this project")
			}
		}
		return &pb.SetProjectTeamResponse{Project: existing}, nil
	}
	if !privileged {
		if p.OperatorID == "" {
			return nil, status.Error(codes.PermissionDenied, "team owner or admin role required")
		}
		if oldTeamID != "" {
			role, err := c.teamCallerRole(ctx, oldTeamID, p.OperatorID)
			if err != nil {
				return nil, status.Error(codes.Internal, err.Error())
			}
			if role != teamRoleOwner && role != teamRoleAdmin {
				return nil, status.Error(codes.PermissionDenied, "team owner or admin role required for the current owning team")
			}
		} else if !c.projectAllowed(ctx, projectID) {
			// A team manager cannot pull an otherwise inaccessible unowned
			// project into their team just by guessing its id.
			return nil, status.Error(codes.PermissionDenied, "operator is not assigned to this project")
		}
		if teamID != "" {
			role, err := c.teamCallerRole(ctx, teamID, p.OperatorID)
			if err != nil {
				return nil, status.Error(codes.Internal, err.Error())
			}
			if role != teamRoleOwner && role != teamRoleAdmin {
				return nil, status.Error(codes.PermissionDenied, "team owner or admin role required for the target team")
			}
		}
	}
	var affected []string
	if oldTeamID != "" {
		affected = append(affected, c.teamMemberIDs(ctx, oldTeamID)...)
	}
	if teamID != "" {
		affected = append(affected, c.teamMemberIDs(ctx, teamID)...)
	}
	now := c.now().UTC().UnixMilli()
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE projects SET team_id = ?, updated_at = ? WHERE project_id = ?`, teamID, now, projectID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return status.Error(codes.NotFound, "project not found")
		}
		return appendTeamAudit(ctx, tx, actorID, "project.team_assign", "project.team_changed", "project", projectID,
			map[string]any{"project_id": projectID, "team_id": teamID, "previous_team_id": oldTeamID}, now)
	})
	if err != nil {
		return nil, teamRPCError(err)
	}
	c.refreshOperators(ctx, affected)
	updated, err := c.loadProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return &pb.SetProjectTeamResponse{Project: updated}, nil
}
