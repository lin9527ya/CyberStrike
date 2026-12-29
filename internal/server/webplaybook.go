package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type webPlaybookRequest struct {
	PlaybookID       string                    `json:"playbookId"`
	SessionID        string                    `json:"sessionId"`
	Params           map[string]map[string]any `json:"params,omitempty"`
	WaitDependencies bool                      `json:"waitDependencies,omitempty"`
}

func writeWebPlaybookError(rw http.ResponseWriter, err error) {
	st, ok := status.FromError(err)
	if !ok {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	code := http.StatusInternalServerError
	switch st.Code() {
	case codes.InvalidArgument:
		code = http.StatusBadRequest
	case codes.NotFound:
		code = http.StatusNotFound
	case codes.PermissionDenied:
		code = http.StatusForbidden
	case codes.Unauthenticated:
		code = http.StatusUnauthorized
	case codes.FailedPrecondition, codes.Aborted:
		code = http.StatusConflict
	}
	writeWebJSON(rw, code, map[string]any{"error": st.Message()})
}

func (w *connectWeb) handleWebPlaybook(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, _, err := w.authorizeOperatorAPI(r); err != nil {
			writeWebAuthError(rw, err)
			return
		}
		repo := w.app.playbookRepository()
		if repo == nil {
			writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "Playbook 仓库未就绪"})
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"playbooks": repo.List()})
	case http.MethodPost:
		ctx, who, err := w.authorizeOperatorAPI(r)
		if err != nil {
			writeWebAuthError(rw, err)
			return
		}
		if w.control == nil {
			writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "控制平面未就绪"})
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, 64<<10))
		if err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "请求过大"})
			return
		}
		var req webPlaybookRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "无效 JSON：" + err.Error()})
			return
		}
		if strings.TrimSpace(req.PlaybookID) == "" {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "playbookId 必填"})
			return
		}
		if strings.TrimSpace(req.SessionID) == "" {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "sessionId 必填"})
			return
		}
		actorID, kind, priority := actorFromContext(ctx, who)
		res, def, err := w.control.executePlaybook(ctx, actorID, kind, priority,
			req.PlaybookID, req.SessionID, req.Params, req.WaitDependencies)
		if err != nil {
			writeWebPlaybookError(rw, err)
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{
			"playbookId": def.ID,
			"run":        res,
		})
	default:
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET / POST"})
	}
}

// handleWebPlaybookRuns exposes the persistent trace-linked playbook run
// ledger (read-only operator view).
func (w *connectWeb) handleWebPlaybookRuns(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	repo := w.app.playbookRepository()
	if repo == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "Playbook 仓库未就绪"})
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	runs, err := repo.ListRuns(r.Context(), r.URL.Query().Get("playbookId"), r.URL.Query().Get("sessionId"), limit)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{"runs": runs})
}
