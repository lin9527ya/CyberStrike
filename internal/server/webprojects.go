package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func projectToWebMap(p *pb.Project) map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{
		"projectId": p.GetProjectId(), "name": p.GetName(), "description": p.GetDescription(),
		"color": p.GetColor(), "status": p.GetStatus(), "implicit": p.GetImplicit(),
		"teamId":    p.GetTeamId(),
		"createdBy": p.GetCreatedBy(), "createdAt": p.GetCreatedAt(), "updatedAt": p.GetUpdatedAt(),
	}
}

func (w *connectWeb) handleWebProjects(rw http.ResponseWriter, r *http.Request) {
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	if w.control == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "控制平面未就绪"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		resp, err := w.control.ListProjects(ctx, &pb.ListProjectsRequest{})
		if err != nil {
			writeWebPlaybookError(rw, err)
			return
		}
		out := make([]map[string]any, 0, len(resp.GetProjects()))
		for _, p := range resp.GetProjects() {
			out = append(out, projectToWebMap(p))
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"projects": out})
	case http.MethodPost:
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 32<<10))
		if err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "请求过大"})
			return
		}
		var req struct {
			ProjectID   string `json:"projectId"`
			Name        string `json:"name"`
			Description string `json:"description"`
			Color       string `json:"color"`
			Status      string `json:"status"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "无效 JSON：" + err.Error()})
			return
		}
		resp, err := w.control.UpsertProject(ctx, &pb.UpsertProjectRequest{Project: &pb.Project{
			ProjectId: strings.TrimSpace(req.ProjectID), Name: req.Name,
			Description: req.Description, Color: req.Color, Status: req.Status,
		}})
		if err != nil {
			writeWebPlaybookError(rw, err)
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"project": projectToWebMap(resp.GetProject())})
	default:
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET / POST"})
	}
}

func (w *connectWeb) handleWebProjectItem(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	if w.control == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "控制平面未就绪"})
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/web/projects/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || (parts[1] != "archive" && parts[1] != "unarchive") {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "未知项目操作"})
		return
	}
	archived := parts[1] == "archive"
	resp, err := w.control.ArchiveProject(ctx, &pb.ArchiveProjectRequest{ProjectId: parts[0], Archived: archived})
	if err != nil {
		writeWebPlaybookError(rw, err)
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"project": projectToWebMap(resp.GetProject())})
}
