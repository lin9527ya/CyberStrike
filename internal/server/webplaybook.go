package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/playbook"
)

type webPlaybookRequest struct {
	PlaybookID       string                    `json:"playbookId"`
	SessionID        string                    `json:"sessionId"`
	Params           map[string]map[string]any `json:"params,omitempty"`
	WaitDependencies bool                      `json:"waitDependencies,omitempty"`
}

func (w *connectWeb) handleWebPlaybook(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if _, _, err := w.authorizeOperatorAPI(r); err != nil {
			writeWebAuthError(rw, err)
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"playbooks": playbook.List()})
	case http.MethodPost:
		ctx, _, err := w.authorizeOperatorAPI(r)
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
		pbDef, ok := playbook.Lookup(req.PlaybookID)
		if !ok {
			writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "未知 Playbook：" + req.PlaybookID})
			return
		}
		// Pre-validate presence of required params before creating any task.
		for _, n := range pbDef.Nodes {
			if len(n.RequiresParam) == 0 {
				continue
			}
			supplied := req.Params[n.ID]
			for _, key := range n.RequiresParam {
				if _, exists := supplied[key]; !exists {
					if _, inDefault := n.Params[key]; !inDefault {
						writeWebJSON(rw, http.StatusBadRequest, map[string]any{
							"error": "节点 " + n.ID + " 缺少必填参数 " + key,
						})
						return
					}
				}
			}
		}
		waitDeps := req.WaitDependencies
		var opts []playbook.ExecuteOption
		if waitDeps && w.app.tasks != nil {
			opts = append(opts, playbook.WithDependencyWait(func(callCtx context.Context, taskID string) (string, error) {
				tk, terr := w.app.tasks.GetTask(callCtx, taskID)
				if terr != nil {
					return "", terr
				}
				return tk.GetState().String(), nil
			}, 200*time.Millisecond, 5*time.Minute))
		}
		res, err := playbook.Execute(ctx, pbDef, req.SessionID, req.Params, func(callCtx context.Context, step playbook.SubmitRequest) (playbook.SubmitResponse, error) {
			traceID := strings.TrimSpace(step.TraceID)
			if traceID == "" {
				traceID = strings.TrimSpace(resTrace(callCtx))
			}
			resp, cerr := w.control.CreateTask(callCtx, &pb.CreateTaskRequest{
				SessionId:    step.SessionID,
				CapabilityId: step.CapabilityID,
				ParamsJson:   step.ParamsJSON,
				TraceId:      traceID,
			})
			if cerr != nil {
				return playbook.SubmitResponse{}, webPlaybookErr(cerr)
			}
			tk := resp.GetTask()
			return playbook.SubmitResponse{TaskID: tk.GetTaskId(), State: tk.GetState().String()}, nil
		})
		if err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{
			"playbookId": pbDef.ID,
			"run":        res,
		})
	default:
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET / POST"})
	}
}

func resTrace(ctx context.Context) string {
	if md, ok := ctx.Value(httpTraceKey{}).(string); ok {
		return md
	}
	return ""
}

type httpTraceKey struct{}

func webPlaybookErr(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	if st.Code() == codes.InvalidArgument {
		return errors.New(st.Message())
	}
	return errors.New(st.Message())
}
