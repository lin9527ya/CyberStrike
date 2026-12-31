package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

const (
	roleAdmin    = "admin"
	roleOperator = "operator"
	roleAuditor  = "auditor"

	operatorTokenPrefix = "csop_"
)

var operatorNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]{1,63}$`)

// operatorDeniedMethods lists operations reserved for the admin role when
// authenticated with a named operator account token. mTLS operator
// certificates retain the existing full ControlService role matrix.
var operatorDeniedMethods = map[string]bool{
	"CreateOperator": true, "ListOperators": true, "UpdateOperator": true, "RotateOperatorToken": true, "DeleteOperator": true,
	"ReloadPolicy": true, "PublishCapability": true,
	"PrepareServerKeyRotation": true, "ActivateServerKeyRotation": true, "RetireServerKey": true,
	"IssueRoleCertificate": true, "RevokeCertificate": true,
	"CreateEdgeNode": true, "UpdateEdgeNode": true, "RevokeEdgeNode": true,
	"PublishShapingProfile": true, "DeleteShapingProfile": true,
	"StartShapingRollout": true, "CommitShapingRollout": true, "RollbackShapingRollout": true,
	"ShredEnvelope": true, "FreezeServer": true,
	"UpsertArsenalEntry": true, "DeleteArsenalEntry": true,
	"UpsertModulePackage": true, "DeleteModulePackage": true,
	"CreateWebhookSubscription": true, "DeleteWebhookSubscription": true,
	"RedeliverWebhookDelivery": true, "TestWebhookSubscription": true,
}

var auditorReadMethods = map[string]bool{
	"GetServerInfo": true, "Keepalive": true,
	"ListListeners": true, "ListSessions": true, "GetImplant": true,
	"GetTask": true, "ListTasks": true, "ListCapabilities": true,
	"ListEvents": true, "WatchEvents": true, "GetTrace": true, "GetArtifact": true,
	"ListPayloads": true, "DiffPayloads": true, "ListJobs": true, "ListFootprints": true, "ListPlaybooks": true, "GetPlaybook": true, "ListPlaybookRuns": true,
	"SimulatePolicy": true, "ListPolicyRules": true,
	"ListEnvelopes": true, "ListApprovals": true, "ListLeases": true,
	"GetWorldGraph": true, "GetDiagnostics": true,
	"QueryAttackPaths": true, "QueryUnexploredFrontier": true,
	"GetServerKeyStatus": true, "ListCertificates": true,
	"ListEdgeNodes": true, "ListShapingProfiles": true, "GetEdgeBundle": true,
	"GetShapingRollout": true, "ListShapingRollouts": true,
	"ListProjects": true,
	"ListTeams":    true, "ListTeamMembers": true, "ListTeamInvites": true,
	"ListTargetRateLocks": true,
	"ListArsenalEntries":  true, "MatchArsenal": true,
	"ListModulePackages":       true,
	"ListWebhookSubscriptions": true, "ListWebhookDeliveries": true,
}

// controlAccountMethodAllowed enforces named-account RBAC at the RPC boundary.
func controlAccountMethodAllowed(role, method string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case roleAdmin:
		return true
	case roleOperator:
		return !operatorDeniedMethods[method]
	case roleAuditor:
		return auditorReadMethods[method]
	default:
		return false
	}
}

func validAccountRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case roleAdmin, roleOperator, roleAuditor:
		return true
	default:
		return false
	}
}

func normalizeAccountRole(role string) (string, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = roleOperator
	}
	if !validAccountRole(role) {
		return "", fmt.Errorf("role must be admin, operator or auditor")
	}
	return role, nil
}

func normalizeOperatorProjects(in []string) ([]string, error) {
	set := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if id != "*" {
			if err := validateProjectID(id); err != nil {
				return nil, err
			}
		}
		if set[id] {
			continue
		}
		set[id] = true
		out = append(out, id)
		if len(out) > 64 {
			return nil, errors.New("too many project scopes (max 64)")
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func hashOperatorToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func generateOperatorToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return operatorTokenPrefix + hex.EncodeToString(raw[:]), nil
}

func operatorToPB(o operatorAccount) *pb.OperatorAccount {
	return &pb.OperatorAccount{
		OperatorId: o.OperatorID, Name: o.Name, Role: o.Role,
		Projects: append([]string(nil), o.Projects...), Status: o.Status,
		CreatedBy: o.CreatedBy, CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt,
	}
}

type operatorAccount struct {
	OperatorID string
	Name       string
	Role       string
	Projects   []string
	Status     string
	CreatedBy  string
	CreatedAt  int64
	UpdatedAt  int64
}

func scanOperator(row interface{ Scan(...any) error }) (operatorAccount, error) {
	var o operatorAccount
	var projectsJSON string
	if err := row.Scan(&o.OperatorID, &o.Name, &o.Role, &projectsJSON, &o.Status, &o.CreatedBy, &o.CreatedAt, &o.UpdatedAt); err != nil {
		return o, err
	}
	if strings.TrimSpace(projectsJSON) != "" {
		_ = json.Unmarshal([]byte(projectsJSON), &o.Projects)
	}
	if o.Projects == nil {
		o.Projects = []string{}
	}
	return o, nil
}

const operatorCols = `operator_id, name, role, projects_json, status, created_by, created_at, updated_at`

func (c *ControlServer) loadOperatorByID(ctx context.Context, operatorID string) (*operatorAccount, error) {
	o, err := scanOperator(c.app.store.DB().QueryRowContext(ctx, `SELECT `+operatorCols+` FROM operators WHERE operator_id = ?`, operatorID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (c *ControlServer) requireAccountAdmin(ctx context.Context) (tokenPrincipal, error) {
	p := c.effectiveAccountPrincipal(ctx)
	if p.Role != roleAdmin {
		return p, status.Error(codes.PermissionDenied, "admin role required for operator account management")
	}
	return p, nil
}

// effectiveAccountPrincipal resolves the caller session/token principal. mTLS
// control planes and legacy test helpers keep unrestricted project scope.
func (c *ControlServer) effectiveAccountPrincipal(ctx context.Context) tokenPrincipal {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		for _, raw := range md.Get("authorization") {
			token := strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
			token = strings.TrimSpace(strings.TrimPrefix(token, "bearer "))
			if token == "" {
				continue
			}
			if p, ok := c.tokens.ValidatePrincipal(token); ok {
				return p
			}
		}
	}
	if p, ok := controlPrincipalFromContext(ctx); ok {
		return tokenPrincipal{Operator: p.CommonName, Role: roleAdmin, Projects: []string{"*"}}
	}
	return tokenPrincipal{Role: roleAdmin, Projects: []string{"*"}}
}

func (p tokenPrincipal) projectScope() (all bool, allowed map[string]bool) {
	if p.Role == roleAdmin {
		return true, nil
	}
	allowed = map[string]bool{}
	for _, raw := range p.Projects {
		id := strings.TrimSpace(raw)
		if id == "*" {
			return true, nil
		}
		if id != "" {
			allowed[id] = true
		}
	}
	return false, allowed
}

func (c *ControlServer) projectAllowed(ctx context.Context, projectID string) bool {
	all, allowed := c.effectiveAccountPrincipal(ctx).projectScope()
	if all {
		return true
	}
	return projectID != "" && allowed[strings.TrimSpace(projectID)]
}

func (c *ControlServer) requireProjectAccess(ctx context.Context, projectID string) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" || c.projectAllowed(ctx, projectID) {
		return nil
	}
	p := c.effectiveAccountPrincipal(ctx)
	return status.Errorf(codes.PermissionDenied, "operator %q is not assigned to project %q", p.Operator, projectID)
}

func (c *ControlServer) sessionProject(ctx context.Context, sessionID string) (string, error) {
	var vrf string
	err := c.app.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM sessions WHERE session_id = ?`, strings.TrimSpace(sessionID)).Scan(&vrf)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return vrf, err
}

func (c *ControlServer) requireSessionAccess(ctx context.Context, sessionID string) error {
	vrf, err := c.sessionProject(ctx, sessionID)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	if vrf == "" {
		return nil
	}
	return c.requireProjectAccess(ctx, vrf)
}

func (c *ControlServer) taskProject(ctx context.Context, taskID string) (string, error) {
	var vrf string
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT s.vrf_id FROM tasks t JOIN sessions s ON s.session_id = t.session_id WHERE t.task_id = ?`, strings.TrimSpace(taskID)).Scan(&vrf)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return vrf, err
}

func (c *ControlServer) requireTaskAccess(ctx context.Context, taskID string) error {
	vrf, err := c.taskProject(ctx, taskID)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	if vrf == "" {
		return nil
	}
	return c.requireProjectAccess(ctx, vrf)
}

func (c *ControlServer) requireListenerAccess(ctx context.Context, listenerID string) error {
	var vrf string
	err := c.app.store.DB().QueryRowContext(ctx, `SELECT vrf_id FROM listeners WHERE listener_id = ?`, strings.TrimSpace(listenerID)).Scan(&vrf)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	return c.requireProjectAccess(ctx, vrf)
}

func (c *ControlServer) sessionVRFMap(ctx context.Context) (map[string]string, error) {
	rows, err := c.app.store.DB().QueryContext(ctx, `SELECT session_id, vrf_id FROM sessions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sid, vrf string
		if err := rows.Scan(&sid, &vrf); err != nil {
			return nil, err
		}
		out[sid] = vrf
	}
	return out, rows.Err()
}

// tokenRBACAuthorize applies named-account RBAC to legacy gRPC token RPCs.
// mTLS connections are authorized by controlMTLS instead.
func tokenRBACAuthorize(ctx context.Context, app *App, fullMethod string) error {
	short := strings.TrimPrefix(fullMethod, controlServicePrefix)
	if short == "Login" {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok || app == nil || app.tokens == nil {
		return nil
	}
	raws := md.Get("authorization")
	if len(raws) == 0 {
		return nil
	}
	token := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raws[0]), "Bearer "))
	if token == "" {
		return nil
	}
	if p, ok := app.tokens.ValidatePrincipal(token); ok {
		if !controlAccountMethodAllowed(p.Role, short) {
			return status.Errorf(codes.PermissionDenied, "account role %q is not permitted to call %s", p.Role, short)
		}
	}
	return nil
}

func tokenRBACUnaryInterceptor(app *App) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := tokenRBACAuthorize(ctx, app, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

func tokenRBACStreamInterceptor(app *App) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := tokenRBACAuthorize(ss.Context(), app, info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

// authenticateAccountToken resolves a bootstrap or named-account token at
// Login time. Bootstrap tokens always map to the admin role.
func (c *ControlServer) authenticateAccountToken(ctx context.Context, token, clientName string) (tokenPrincipal, bool) {
	if c.app.operatorToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(c.app.operatorToken)) == 1 {
		name := strings.TrimSpace(clientName)
		if name == "" {
			name = "operator"
		}
		return tokenPrincipal{Operator: name, Role: roleAdmin, Projects: []string{"*"}, OperatorID: "bootstrap", Bootstrap: true}, true
	}
	if !strings.HasPrefix(token, operatorTokenPrefix) {
		return tokenPrincipal{}, false
	}
	acct, err := scanOperator(c.app.store.DB().QueryRowContext(ctx, `SELECT `+operatorCols+` FROM operators WHERE token_hash = ?`, hashOperatorToken(token)))
	if err != nil || !strings.EqualFold(acct.Status, "ACTIVE") {
		return tokenPrincipal{}, false
	}
	role, rerr := normalizeAccountRole(acct.Role)
	if rerr != nil {
		return tokenPrincipal{}, false
	}
	projects, perr := c.resolveOperatorProjects(ctx, acct)
	if perr != nil {
		projects = append([]string{}, acct.Projects...)
	}
	return tokenPrincipal{
		Operator: acct.Name, Role: role, Projects: projects, OperatorID: acct.OperatorID,
	}, true
}

// --- operator management RPCs ----------------------------------------------

func (c *ControlServer) CreateOperator(ctx context.Context, req *pb.CreateOperatorRequest) (*pb.CreateOperatorResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	actor, err := c.requireAccountAdmin(ctx)
	if err != nil {
		return nil, err
	}
	actorID := actor.Operator
	if actorID == "" {
		actorID = "admin"
	}
	name := strings.TrimSpace(req.GetName())
	if !operatorNameRE.MatchString(name) {
		return nil, status.Error(codes.InvalidArgument, "name must be 2..64 chars of [A-Za-z0-9_.@-]")
	}
	role, err := normalizeAccountRole(req.GetRole())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	projects, err := normalizeOperatorProjects(req.GetProjects())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	token, err := generateOperatorToken()
	if err != nil {
		return nil, status.Error(codes.Internal, "generate token failed")
	}
	now := c.now().UTC().UnixMilli()
	opID := csid.New()
	projectsJSON, _ := json.Marshal(projects)
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var dup int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM operators WHERE name = ?`, name).Scan(&dup); err != nil {
			return err
		}
		if dup > 0 {
			return status.Error(codes.AlreadyExists, "operator name already exists")
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO operators (operator_id, name, role, projects_json, token_hash, status, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)`,
			opID, name, role, string(projectsJSON), hashOperatorToken(token), actorID, now, now); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"operator_id": opID, "name": name, "role": role, "projects": projects})
		if err := store.AppendAudit(ctx, tx, csid.New(), "HUMAN", actorID, "operator.create", "operator", opID, detail, now); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "operator.created", "operator", opID, csid.New(), detail, now)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	acct := operatorAccount{OperatorID: opID, Name: name, Role: role, Projects: projects, Status: "ACTIVE", CreatedBy: actorID, CreatedAt: now, UpdatedAt: now}
	return &pb.CreateOperatorResponse{Operator: operatorToPB(acct), Token: token}, nil
}

func (c *ControlServer) ListOperators(ctx context.Context, _ *pb.ListOperatorsRequest) (*pb.ListOperatorsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	if _, err := c.requireAccountAdmin(ctx); err != nil {
		return nil, err
	}
	rows, err := c.app.store.DB().QueryContext(ctx, `SELECT `+operatorCols+` FROM operators ORDER BY created_at, operator_id`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	defer rows.Close()
	resp := &pb.ListOperatorsResponse{}
	for rows.Next() {
		var o operatorAccount
		var projectsJSON string
		if err := rows.Scan(&o.OperatorID, &o.Name, &o.Role, &projectsJSON, &o.Status, &o.CreatedBy, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		_ = json.Unmarshal([]byte(projectsJSON), &o.Projects)
		if o.Projects == nil {
			o.Projects = []string{}
		}
		resp.Operators = append(resp.Operators, operatorToPB(o))
	}
	return resp, rows.Err()
}

func (c *ControlServer) UpdateOperator(ctx context.Context, req *pb.UpdateOperatorRequest) (*pb.UpdateOperatorResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	actor, err := c.requireAccountAdmin(ctx)
	if err != nil {
		return nil, err
	}
	opID := strings.TrimSpace(req.GetOperatorId())
	if opID == "" {
		return nil, status.Error(codes.InvalidArgument, "operator_id required")
	}
	existing, err := c.loadOperatorByID(ctx, opID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existing == nil {
		return nil, status.Error(codes.NotFound, "operator not found")
	}
	name := existing.Name
	if n := strings.TrimSpace(req.GetName()); n != "" {
		if !operatorNameRE.MatchString(n) {
			return nil, status.Error(codes.InvalidArgument, "invalid operator name")
		}
		name = n
	}
	role := existing.Role
	if r := strings.TrimSpace(req.GetRole()); r != "" {
		role, err = normalizeAccountRole(r)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	projects := existing.Projects
	if req.GetProjectsSet() {
		projects, err = normalizeOperatorProjects(req.GetProjects())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	statusValue := existing.Status
	if s := strings.ToUpper(strings.TrimSpace(req.GetStatus())); s != "" {
		if s != "ACTIVE" && s != "DISABLED" {
			return nil, status.Error(codes.InvalidArgument, "status must be ACTIVE or DISABLED")
		}
		statusValue = s
	}
	projectsJSON, _ := json.Marshal(projects)
	now := c.now().UTC().UnixMilli()
	actorID := actor.Operator
	if actorID == "" {
		actorID = "admin"
	}
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if name != existing.Name {
			var dup int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM operators WHERE name = ? AND operator_id != ?`, name, opID).Scan(&dup); err != nil {
				return err
			}
			if dup > 0 {
				return status.Error(codes.AlreadyExists, "operator name already exists")
			}
		}
		res, err := tx.ExecContext(ctx, `
UPDATE operators SET name = ?, role = ?, projects_json = ?, status = ?, updated_at = ? WHERE operator_id = ?`,
			name, role, string(projectsJSON), statusValue, now, opID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		detail, _ := json.Marshal(map[string]any{"operator_id": opID, "name": name, "role": role, "projects": projects, "status": statusValue})
		if err := store.AppendAudit(ctx, tx, csid.New(), "HUMAN", actorID, "operator.update", "operator", opID, detail, now); err != nil {
			return err
		}
		_, err = store.AppendOutbox(ctx, tx, "operator.updated", "operator", opID, csid.New(), detail, now)
		return err
	})
	if err != nil {
		if st, ok := status.FromError(err); ok {
			return nil, st.Err()
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	if !strings.EqualFold(statusValue, "ACTIVE") || role != existing.Role || name != existing.Name || !sameStringSet(projects, existing.Projects) {
		c.app.tokens.RevokeOperator(existing.Name)
		if name != existing.Name {
			c.app.tokens.RevokeOperator(name)
		}
	}
	acct := operatorAccount{OperatorID: opID, Name: name, Role: role, Projects: projects, Status: statusValue,
		CreatedBy: existing.CreatedBy, CreatedAt: existing.CreatedAt, UpdatedAt: now}
	return &pb.UpdateOperatorResponse{Operator: operatorToPB(acct)}, nil
}

func (c *ControlServer) RotateOperatorToken(ctx context.Context, req *pb.RotateOperatorTokenRequest) (*pb.RotateOperatorTokenResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	actor, err := c.requireAccountAdmin(ctx)
	if err != nil {
		return nil, err
	}
	opID := strings.TrimSpace(req.GetOperatorId())
	if opID == "" {
		return nil, status.Error(codes.InvalidArgument, "operator_id required")
	}
	existing, err := c.loadOperatorByID(ctx, opID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existing == nil {
		return nil, status.Error(codes.NotFound, "operator not found")
	}
	token, err := generateOperatorToken()
	if err != nil {
		return nil, status.Error(codes.Internal, "generate token failed")
	}
	now := c.now().UTC().UnixMilli()
	actorID := actor.Operator
	if actorID == "" {
		actorID = "admin"
	}
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE operators SET token_hash = ?, updated_at = ? WHERE operator_id = ?`, hashOperatorToken(token), now, opID); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"operator_id": opID, "name": existing.Name, "rotated": true})
		if err := store.AppendAudit(ctx, tx, csid.New(), "HUMAN", actorID, "operator.token_rotate", "operator", opID, detail, now); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "operator.token_rotated", "operator", opID, csid.New(), detail, now)
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.tokens.RevokeOperator(existing.Name)
	existing.UpdatedAt = now
	return &pb.RotateOperatorTokenResponse{Operator: operatorToPB(*existing), Token: token}, nil
}

func (c *ControlServer) DeleteOperator(ctx context.Context, req *pb.DeleteOperatorRequest) (*pb.DeleteOperatorResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	actor, err := c.requireAccountAdmin(ctx)
	if err != nil {
		return nil, err
	}
	opID := strings.TrimSpace(req.GetOperatorId())
	if opID == "" {
		return nil, status.Error(codes.InvalidArgument, "operator_id required")
	}
	existing, err := c.loadOperatorByID(ctx, opID)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if existing == nil {
		return nil, status.Error(codes.NotFound, "operator not found")
	}
	now := c.now().UTC().UnixMilli()
	actorID := actor.Operator
	if actorID == "" {
		actorID = "admin"
	}
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM operators WHERE operator_id = ?`, opID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM team_members WHERE operator_id = ?`, opID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE team_invites SET revoked_at = ? WHERE operator_id = ? AND accepted_at = 0 AND revoked_at = 0`, now, opID); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"operator_id": opID, "name": existing.Name})
		if err := store.AppendAudit(ctx, tx, csid.New(), "HUMAN", actorID, "operator.delete", "operator", opID, detail, now); err != nil {
			return err
		}
		_, err := store.AppendOutbox(ctx, tx, "operator.deleted", "operator", opID, csid.New(), detail, now)
		return err
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	c.app.tokens.RevokeOperator(existing.Name)
	return &pb.DeleteOperatorResponse{}, nil
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}
