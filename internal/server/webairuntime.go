package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/mcp"
)

// handleWebAIRuntime exposes a read-only, operator-only snapshot of AI/MCP
// activity as observed by Teamserver: AI_AGENT tasks and trace groups, AI
// playbook runs, AI audit entries, the MCP static/capability tool surface and
// the redaction contract. The endpoint is deterministic and never invokes an
// LLM; when no AI activity exists the UI keeps the runtime drawer hidden.
func (w *connectWeb) handleWebAIRuntime(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	if w.app == nil || w.app.store == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "存储未就绪"})
		return
	}
	snapshot, err := buildAIRuntimeSnapshot(r.Context(), w.app.store.DB())
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, snapshot)
}

type aiRuntimeTask struct {
	TaskID       string         `json:"taskId"`
	SessionID    string         `json:"sessionId"`
	CapabilityID string         `json:"capabilityId"`
	State        string         `json:"state"`
	TraceID      string         `json:"traceId,omitempty"`
	ActorID      string         `json:"actorId"`
	Verdict      string         `json:"verdict,omitempty"`
	MatchedRule  string         `json:"matchedRule,omitempty"`
	PolicyReason string         `json:"policyReason,omitempty"`
	CreatedAt    int64          `json:"createdAt"`
	UpdatedAt    int64          `json:"updatedAt"`
	Policy       map[string]any `json:"-"`
}

type aiRuntimeTrace struct {
	TraceID      string          `json:"traceId"`
	ActorID      string          `json:"actorId"`
	StartedAt    int64           `json:"startedAt"`
	UpdatedAt    int64           `json:"updatedAt"`
	TaskCount    int             `json:"taskCount"`
	Capabilities []string        `json:"capabilities"`
	States       []string        `json:"states"`
	Tasks        []aiRuntimeTask `json:"tasks"`
}

func buildAIRuntimeSnapshot(ctx context.Context, db *sql.DB) (map[string]any, error) {
	tasks := []aiRuntimeTask{}
	rows, err := db.QueryContext(ctx, `
SELECT task_id, session_id, capability_id, state, trace_id, actor_id, policy_verdict_json, created_at, updated_at
FROM tasks WHERE actor_kind = 'AI_AGENT' ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var t aiRuntimeTask
		var verdictJSON string
		if err := rows.Scan(&t.TaskID, &t.SessionID, &t.CapabilityID, &t.State, &t.TraceID, &t.ActorID, &verdictJSON, &t.CreatedAt, &t.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		if strings.TrimSpace(verdictJSON) != "" {
			var p map[string]any
			if json.Unmarshal([]byte(verdictJSON), &p) == nil {
				t.Policy = p
				t.Verdict, _ = p["verdict"].(string)
				t.MatchedRule, _ = p["matchedRuleId"].(string)
				if t.MatchedRule == "" {
					t.MatchedRule, _ = p["matched_rule_id"].(string)
				}
				t.PolicyReason, _ = p["reason"].(string)
			}
		}
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Group recent AI tasks into deterministic trace trajectories (newest first).
	traces := []aiRuntimeTrace{}
	traceIdx := map[string]int{}
	for _, t := range tasks {
		key := t.TraceID
		if key == "" {
			key = t.TaskID
		}
		idx, ok := traceIdx[key]
		if !ok {
			if len(traces) >= 20 {
				continue
			}
			idx = len(traces)
			traceIdx[key] = idx
			traces = append(traces, aiRuntimeTrace{
				TraceID: key, ActorID: t.ActorID, StartedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
			})
		}
		tr := &traces[idx]
		tr.TaskCount++
		if t.CreatedAt < tr.StartedAt || tr.StartedAt == 0 {
			tr.StartedAt = t.CreatedAt
		}
		if t.UpdatedAt > tr.UpdatedAt {
			tr.UpdatedAt = t.UpdatedAt
		}
		tr.Capabilities = appendUnique(tr.Capabilities, t.CapabilityID)
		tr.States = appendUnique(tr.States, t.State)
		tr.Tasks = append(tr.Tasks, t)
	}

	playbookRuns := []map[string]any{}
	runRows, err := db.QueryContext(ctx, `
SELECT run_id, playbook_id, session_id, trace_id, actor_id, submitted, failed, skipped, started_at, finished_at
FROM playbook_runs WHERE actor_kind = 'AI_AGENT' ORDER BY started_at DESC LIMIT 20`)
	if err != nil {
		return nil, err
	}
	for runRows.Next() {
		var runID, pbID, sid, traceID, actorID string
		var submitted, failed, skipped int
		var startedAt, finishedAt int64
		if err := runRows.Scan(&runID, &pbID, &sid, &traceID, &actorID, &submitted, &failed, &skipped, &startedAt, &finishedAt); err != nil {
			runRows.Close()
			return nil, err
		}
		playbookRuns = append(playbookRuns, map[string]any{
			"runId": runID, "playbookId": pbID, "sessionId": sid, "traceId": traceID,
			"actorId": actorID, "submitted": submitted, "failed": failed, "skipped": skipped,
			"startedAt": startedAt, "finishedAt": finishedAt,
		})
	}
	if err := runRows.Err(); err != nil {
		runRows.Close()
		return nil, err
	}
	runRows.Close()

	audits := []map[string]any{}
	auditRows, err := db.QueryContext(ctx, `
SELECT audit_id, action, target_type, target_id, trace_id, actor_id, created_at
FROM audit_ledger WHERE actor_kind = 'AI_AGENT' ORDER BY created_at DESC LIMIT 30`)
	if err != nil {
		return nil, err
	}
	for auditRows.Next() {
		var auditID, action, targetType, targetID, traceID, actorID string
		var createdAt int64
		if err := auditRows.Scan(&auditID, &action, &targetType, &targetID, &traceID, &actorID, &createdAt); err != nil {
			auditRows.Close()
			return nil, err
		}
		audits = append(audits, map[string]any{
			"auditId": auditID, "action": action, "targetType": targetType, "targetId": targetID,
			"traceId": traceID, "actorId": actorID, "createdAt": createdAt,
		})
	}
	if err := auditRows.Err(); err != nil {
		auditRows.Close()
		return nil, err
	}
	auditRows.Close()

	// MCP surface: static tools per role plus the AI-allowed capability tools
	// with the same roleCallable rules the MCP adapter enforces.
	capTools := []map[string]any{}
	for _, b := range capability.List() {
		if !b.AIAllowed {
			continue
		}
		rolesAllowed := []string{"executor"}
		if !b.MutatesState && b.NoiseTier <= 1 {
			rolesAllowed = append(rolesAllowed, "recon")
		}
		capTools = append(capTools, map[string]any{
			"id": b.ID, "summary": b.Summary, "noiseTier": b.NoiseTier,
			"mutatesState": b.MutatesState, "cleanupRecipeId": b.CleanupRecipeID,
			"roles": rolesAllowed,
		})
	}
	sort.Slice(capTools, func(i, j int) bool { return capTools[i]["id"].(string) < capTools[j]["id"].(string) })
	staticCatalog := mcp.StaticToolCatalog()
	staticCount := 0
	for _, role := range staticCatalog {
		if tools, ok := role["tools"].([]map[string]any); ok {
			staticCount += len(tools)
		}
	}
	available := len(tasks) > 0 || len(playbookRuns) > 0 || len(audits) > 0
	return map[string]any{
		"available": available,
		"summary": map[string]any{
			"aiTasks": len(tasks), "aiPlaybookRuns": len(playbookRuns), "aiAudits": len(audits),
			"mcpRoles": len(staticCatalog), "mcpStaticTools": staticCount,
			"aiAllowedCapabilities": len(capTools),
		},
		"mcp": map[string]any{
			"staticTools":     staticCatalog,
			"capabilityTools": capTools,
		},
		"redaction": map[string]any{
			"enforcement": "synthetic tokens + taint fence + 512 KiB output cap",
			"notes": []string{
				"MCP 投影将主机名、用户名、域、IP 与会话 ID 替换为合成令牌，原始目标文本只在 taint fence 内展示。",
				"凭据明文与原始工件字节不进入模型上下文；工具输出上限 512 KiB 并显式截断。",
				"agentd 的 redaction map、checkpoint 与 trajectory 支持 --data-key-file 密封存储；MCP 永不接受 force。",
				"Playbook 建议以 AI_AGENT 身份提交，每步仍经过策略/RoE/HITL/租约与信封闸口；AI 禁用能力会被硬拒。",
			},
		},
		"trajectories": traces,
		"playbookRuns": playbookRuns,
		"audits":       audits,
	}, nil
}

func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}
