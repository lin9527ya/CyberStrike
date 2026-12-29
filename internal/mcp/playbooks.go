package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/redact"
)

func (s *Server) capabilityMap(ctx context.Context) (map[string]Capability, error) {
	caps, err := s.loadCapabilities(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Capability, len(caps))
	for _, c := range caps {
		out[c.ID] = c
	}
	return out, nil
}

func (s *Server) playbookRoleAllowed(def *pb.Playbook, caps map[string]Capability) bool {
	if def == nil || len(def.GetNodes()) == 0 {
		return false
	}
	for _, n := range def.GetNodes() {
		c, ok := caps[n.GetCapabilityId()]
		if !ok || !c.roleCallable(s.role) {
			return false
		}
	}
	return true
}

func (s *Server) toolListPlaybooks(ctx context.Context) (map[string]any, error) {
	resp, err := s.client.ListPlaybooks(ctx, &pb.ListPlaybooksRequest{})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", errors.New(s.redactor.ProjectText(err.Error())))
	}
	caps, err := s.capabilityMap(ctx)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	books := append([]*pb.Playbook(nil), resp.GetPlaybooks()...)
	sort.SliceStable(books, func(i, j int) bool { return books[i].GetId() < books[j].GetId() })
	out := make([]map[string]any, 0, len(books))
	for _, def := range books {
		if !s.playbookRoleAllowed(def, caps) {
			continue
		}
		nodes := make([]map[string]any, 0, len(def.GetNodes()))
		for _, n := range def.GetNodes() {
			item := map[string]any{
				"node_id": n.GetId(), "capability_id": n.GetCapabilityId(),
				"optional": n.GetOptional(), "continue_on_error": n.GetContinueOnError(),
			}
			if label := strings.TrimSpace(n.GetLabel()); label != "" {
				item["label"] = s.redactor.ProjectText(label)
			}
			if req := n.GetRequiresParams(); len(req) > 0 {
				item["requires_params"] = append([]string(nil), req...)
			}
			nodes = append(nodes, item)
		}
		out = append(out, map[string]any{
			"playbook_id": def.GetId(), "name": s.redactor.ProjectText(def.GetName()),
			"description":  s.redactor.ProjectText(def.GetDescription()),
			"error_policy": def.GetErrorPolicy(), "max_noise_tier": def.GetMaxNoiseTier(),
			"builtin": def.GetBuiltin(), "nodes": nodes,
		})
	}
	return map[string]any{
		"playbooks": out, "count": len(out),
		"note": "Only playbooks whose steps are all callable by this MCP role are listed. Run proposals still pass policy/RoE/HITL/lease gates with AI_AGENT attribution.",
	}, nil
}

func (s *Server) toolProposePlaybook(ctx context.Context, args map[string]any) (map[string]any, error) {
	playbookID := strings.TrimSpace(str(args["playbook_id"]))
	if playbookID == "" {
		return nil, toolErr("E_INVALID_PARAMS", errors.New("playbook_id required"))
	}
	sessionID, err := s.resolveSession(str(args["session"]))
	if err != nil {
		return nil, err
	}
	rawParams := map[string]any{}
	if v, ok := args["params"]; ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, toolErr("E_INVALID_PARAMS", errors.New("params must be an object keyed by node id"))
		}
		rawParams = m
	}
	resp, err := s.client.ListPlaybooks(ctx, &pb.ListPlaybooksRequest{})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", errors.New(s.redactor.ProjectText(err.Error())))
	}
	var def *pb.Playbook
	for _, candidate := range resp.GetPlaybooks() {
		if candidate.GetId() == playbookID {
			def = candidate
			break
		}
	}
	if def == nil {
		return nil, toolErr("E_INVALID_PARAMS", fmt.Errorf("unknown playbook %q", playbookID))
	}
	caps, err := s.capabilityMap(ctx)
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", err)
	}
	if !s.playbookRoleAllowed(def, caps) {
		return nil, toolErr("E_FORBIDDEN", fmt.Errorf("playbook %q contains capabilities not callable by role %s", playbookID, s.role))
	}
	nodeCaps := map[string]Capability{}
	for _, n := range def.GetNodes() {
		nodeCaps[n.GetId()] = caps[n.GetCapabilityId()]
	}
	for nodeID := range rawParams {
		if _, ok := nodeCaps[nodeID]; !ok {
			return nil, toolErr("E_INVALID_PARAMS", fmt.Errorf("unknown node %q in params", nodeID))
		}
	}
	encoded := map[string]string{}
	nodeIDs := make([]string, 0, len(rawParams))
	for nodeID := range rawParams {
		nodeIDs = append(nodeIDs, nodeID)
	}
	sort.Strings(nodeIDs)
	for _, nodeID := range nodeIDs {
		value := rawParams[nodeID]
		if value == nil {
			continue
		}
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, toolErr("E_INVALID_PARAMS", fmt.Errorf("params for node %q must be an object", nodeID))
		}
		rawJSON, merr := json.Marshal(obj)
		if merr != nil {
			return nil, toolErr("E_INVALID_PARAMS", merr)
		}
		capDef := nodeCaps[nodeID]
		if err := redact.ValidateJSONSchema([]byte(capDef.ParamsSchema), rawJSON); err != nil {
			return nil, toolErr("E_INVALID_PARAMS", fmt.Errorf("node %s: %w", nodeID, err))
		}
		restored, rerr := s.redactor.RestoreJSON(capDef.ParamsSchema, rawJSON)
		if rerr != nil {
			return nil, toolErr("E_INVALID_PARAMS", rerr)
		}
		var check map[string]any
		if err := json.Unmarshal(restored, &check); err != nil {
			return nil, toolErr("E_INVALID_PARAMS", fmt.Errorf("node %s restored params invalid: %w", nodeID, err))
		}
		encoded[nodeID] = string(restored)
	}
	runResp, err := s.client.RunPlaybook(ctx, &pb.RunPlaybookRequest{
		PlaybookId: playbookID, SessionId: sessionID, ParamsJson: encoded,
		WaitDependencies: false,
	})
	if err != nil {
		return nil, toolErr("E_CONTROL_ERROR", errors.New(s.redactor.ProjectText(err.Error())))
	}
	run := s.playbookRunView(runResp.GetRun())
	run["note"] = "Steps were submitted as AI_AGENT tasks through normal policy/RoE/HITL/lease gates; use task_ticket_status with each ticket_id to follow them."
	return run, nil
}

func (s *Server) playbookRunView(run *pb.PlaybookRun) map[string]any {
	if run == nil {
		return map[string]any{}
	}
	results := make([]map[string]any, 0, len(run.GetResults()))
	for _, nr := range run.GetResults() {
		item := map[string]any{
			"node_id": nr.GetNodeId(), "capability_id": nr.GetCapabilityId(),
			"status": nr.GetStatus(), "state": strings.TrimPrefix(nr.GetState(), "TASK_STATE_"),
		}
		if nr.GetTaskId() != "" {
			item["ticket_id"] = nr.GetTaskId()
		}
		if nr.GetError() != "" {
			item["error"] = s.redactor.ProjectText(nr.GetError())
		}
		if nr.GetWarning() != "" {
			item["warning"] = s.redactor.ProjectText(nr.GetWarning())
		}
		results = append(results, item)
	}
	return map[string]any{
		"run_id": run.GetRunId(), "playbook_id": run.GetPlaybookId(),
		"session_ref": sessionRef(s, run.GetSessionId()), "trace_id": run.GetTraceId(),
		"submitted": run.GetSubmitted(), "failed": run.GetFailed(), "skipped": run.GetSkipped(),
		"order": append([]string{}, run.GetOrder()...), "results": results,
		"actor_kind": "AI_AGENT",
		"started_at": run.GetStartedAt(), "finished_at": run.GetFinishedAt(),
	}
}
