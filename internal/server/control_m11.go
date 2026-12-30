package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	csid "github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

var projectColorRE = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

var projectPalette = []string{
	"#4f8cff", "#16a34a", "#d97706", "#dc2626",
	"#7c3aed", "#0891b2", "#db2777", "#65a30d",
}

func projectColor(id string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(id)))
	return projectPalette[int(sum[0])%len(projectPalette)]
}

func validateProjectID(id string) error {
	if id == "" {
		return errors.New("project_id required")
	}
	if len(id) > 64 {
		return errors.New("project_id too long (max 64)")
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f || r == ' ' || r == '/' || r == '\\' {
			return fmt.Errorf("project_id contains invalid character %q", r)
		}
	}
	return nil
}

func normalizeProjectColor(color, id string) (string, error) {
	color = strings.ToLower(strings.TrimSpace(color))
	if color == "" {
		return projectColor(id), nil
	}
	if !projectColorRE.MatchString(color) {
		return "", errors.New("color must be a #RRGGBB hex value")
	}
	return color, nil
}

func projectToPB(p *pb.Project) *pb.Project { return p }

func (a *App) requireActiveProject(ctx context.Context, projectID string) error {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return nil
	}
	var st string
	err := a.store.DB().QueryRowContext(ctx, `SELECT status FROM projects WHERE project_id = ?`, projectID).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	if strings.EqualFold(st, "ARCHIVED") {
		return status.Errorf(codes.FailedPrecondition, "project %q is archived", projectID)
	}
	return nil
}

func (c *ControlServer) ListProjects(ctx context.Context, _ *pb.ListProjectsRequest) (*pb.ListProjectsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	return c.listProjects(ctx)
}

func (c *ControlServer) listProjects(ctx context.Context) (*pb.ListProjectsResponse, error) {
	projects := map[string]*pb.Project{}
	rows, err := c.app.store.DB().QueryContext(ctx, `
SELECT project_id, name, description, color, status, team_id, created_by, created_at, updated_at
FROM projects ORDER BY project_id`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	for rows.Next() {
		var p pb.Project
		if err := rows.Scan(&p.ProjectId, &p.Name, &p.Description, &p.Color, &p.Status, &p.TeamId, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
			rows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		projects[p.ProjectId] = &p
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	rows.Close()
	// Discover VRFs that only exist implicitly in current state.
	discoveredRows, err := c.app.store.DB().QueryContext(ctx, `
SELECT DISTINCT vrf_id FROM listeners
UNION SELECT DISTINCT vrf_id FROM sessions
UNION SELECT DISTINCT vrf_id FROM envelopes
UNION SELECT DISTINCT vrf_id FROM canonical_nodes
ORDER BY vrf_id`)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	discovered := []string{}
	for discoveredRows.Next() {
		var vrf string
		if err := discoveredRows.Scan(&vrf); err != nil {
			discoveredRows.Close()
			return nil, status.Error(codes.Internal, err.Error())
		}
		if strings.TrimSpace(vrf) != "" {
			discovered = append(discovered, vrf)
		}
	}
	if err := discoveredRows.Err(); err != nil {
		discoveredRows.Close()
		return nil, status.Error(codes.Internal, err.Error())
	}
	discoveredRows.Close()
	for _, vrf := range discovered {
		if _, ok := projects[vrf]; ok {
			continue
		}
		projects[vrf] = &pb.Project{
			ProjectId: vrf, Name: vrf, Color: projectColor(vrf), Status: "ACTIVE", Implicit: true,
		}
	}
	ids := make([]string, 0, len(projects))
	for id := range projects {
		ids = append(ids, id)
	}
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && ids[j] < ids[j-1]; j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
	resp := &pb.ListProjectsResponse{Projects: make([]*pb.Project, 0, len(ids))}
	for _, id := range ids {
		if c.projectAllowed(ctx, id) {
			resp.Projects = append(resp.Projects, projectToPB(projects[id]))
		}
	}
	return resp, nil
}

func (c *ControlServer) UpsertProject(ctx context.Context, req *pb.UpsertProjectRequest) (*pb.UpsertProjectResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	in := req.GetProject()
	if in == nil {
		return nil, status.Error(codes.InvalidArgument, "project required")
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)
	id := strings.TrimSpace(in.GetProjectId())
	if err := validateProjectID(id); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	name := strings.TrimSpace(in.GetName())
	if name == "" {
		name = id
	}
	if len(name) > 128 {
		return nil, status.Error(codes.InvalidArgument, "name too long (max 128)")
	}
	desc := strings.TrimSpace(in.GetDescription())
	if len(desc) > 512 {
		return nil, status.Error(codes.InvalidArgument, "description too long (max 512)")
	}
	color, err := normalizeProjectColor(in.GetColor(), id)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	projectStatus := strings.ToUpper(strings.TrimSpace(in.GetStatus()))
	if projectStatus != "" && projectStatus != "ACTIVE" && projectStatus != "ARCHIVED" {
		return nil, status.Error(codes.InvalidArgument, "status must be ACTIVE or ARCHIVED")
	}
	existing, err := c.loadProject(ctx, id)
	if err != nil {
		return nil, err
	}
	createdAt := time.Now().UTC().UnixMilli()
	createdBy := actorID
	if existing != nil {
		createdAt = existing.CreatedAt
		if strings.TrimSpace(existing.CreatedBy) != "" {
			createdBy = existing.CreatedBy
		}
		if projectStatus == "" {
			projectStatus = existing.Status
		}
	}
	if projectStatus == "" {
		projectStatus = "ACTIVE"
	}
	now := c.now().UTC().UnixMilli()
	traceID := csid.New()
	var saved *pb.Project
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO projects (project_id, name, description, color, status, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(project_id) DO UPDATE SET
  name = excluded.name, description = excluded.description, color = excluded.color,
  status = excluded.status, updated_at = excluded.updated_at`,
			id, name, desc, color, projectStatus, createdBy, createdAt, now); err != nil {
			return fmt.Errorf("project upsert: %w", err)
		}
		detail, _ := json.Marshal(map[string]any{
			"project_id": id, "name": name, "color": color, "status": projectStatus,
		})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, "project.upsert", "project", id, detail, now); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, "project.upsert", "project", id, traceID, detail, now); err != nil {
			return err
		}
		teamID := ""
		if existing != nil {
			teamID = existing.GetTeamId()
		}
		saved = &pb.Project{
			ProjectId: id, Name: name, Description: desc, Color: color, Status: projectStatus,
			TeamId: teamID, CreatedBy: createdBy, CreatedAt: createdAt, UpdatedAt: now,
		}
		return nil
	})
	if err != nil {
		if strings.Contains(err.Error(), "project upsert") {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.UpsertProjectResponse{Project: saved}, nil
}

func (c *ControlServer) ArchiveProject(ctx context.Context, req *pb.ArchiveProjectRequest) (*pb.ArchiveProjectResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	actorKind := playbookActorKind(kind)
	id := strings.TrimSpace(req.GetProjectId())
	if err := validateProjectID(id); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	existing, err := c.loadProject(ctx, id)
	if err != nil {
		return nil, err
	}
	name := id
	desc := ""
	color := projectColor(id)
	createdAt := c.now().UTC().UnixMilli()
	if existing != nil {
		name, desc, color, createdAt = existing.Name, existing.Description, existing.Color, existing.CreatedAt
	}
	nextStatus := "ARCHIVED"
	action := "project.archive"
	topic := "project.archived"
	if !req.GetArchived() {
		nextStatus = "ACTIVE"
		action = "project.unarchive"
		topic = "project.unarchived"
	}
	now := c.now().UTC().UnixMilli()
	traceID := csid.New()
	var saved *pb.Project
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO projects (project_id, name, description, color, status, created_by, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(project_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at`,
			id, name, desc, color, nextStatus, actorID, createdAt, now); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{"project_id": id, "status": nextStatus})
		if err := store.AppendAudit(ctx, tx, traceID, actorKind, actorID, action, "project", id, detail, now); err != nil {
			return err
		}
		if _, err := store.AppendOutbox(ctx, tx, topic, "project", id, traceID, detail, now); err != nil {
			return err
		}
		teamID := ""
		if existing != nil {
			teamID = existing.GetTeamId()
		}
		saved = &pb.Project{
			ProjectId: id, Name: name, Description: desc, Color: color, Status: nextStatus,
			TeamId: teamID, CreatedBy: actorID, CreatedAt: createdAt, UpdatedAt: now,
		}
		return nil
	})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &pb.ArchiveProjectResponse{Project: saved}, nil
}

func (c *ControlServer) loadProject(ctx context.Context, id string) (*pb.Project, error) {
	var p pb.Project
	err := c.app.store.DB().QueryRowContext(ctx, `
SELECT project_id, name, description, color, status, team_id, created_by, created_at, updated_at
FROM projects WHERE project_id = ?`, id).
		Scan(&p.ProjectId, &p.Name, &p.Description, &p.Color, &p.Status, &p.TeamId, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &p, nil
}
