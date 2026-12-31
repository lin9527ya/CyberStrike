package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/playbook"
)

func (a *App) playbookRepository() *playbook.Repository {
	if a == nil {
		return nil
	}
	a.playbookOnce.Do(func() {
		repo, err := playbook.NewRepository(a.store)
		if err != nil {
			if a.logger != nil {
				a.logger.Warn("load persisted playbooks failed; falling back to built-ins", "err", err)
			}
			repo, _ = playbook.NewRepository(nil)
		}
		a.playbooks = repo
	})
	return a.playbooks
}

func playbookActorKind(kind pb.ActorKind) string {
	switch kind {
	case pb.ActorKind_ACTOR_KIND_AI_AGENT:
		return "AI_AGENT"
	case pb.ActorKind_ACTOR_KIND_SERVICE:
		return "SERVICE"
	default:
		return "HUMAN"
	}
}

func playbookToPB(def playbook.Playbook) *pb.Playbook {
	out := &pb.Playbook{
		Id: def.ID, Name: def.Name, Description: def.Description, ErrorPolicy: def.ErrorPolicy,
		MaxNoiseTier: int32(def.MaxNoiseTier), Builtin: def.Builtin, UpdatedAt: def.UpdatedAt,
	}
	for _, n := range def.Nodes {
		paramsJSON := "{}"
		if len(n.Params) > 0 {
			if raw, err := json.Marshal(n.Params); err == nil {
				paramsJSON = string(raw)
			}
		}
		out.Nodes = append(out.Nodes, &pb.PlaybookNode{
			Id: n.ID, CapabilityId: n.CapabilityID, Label: n.Label, ParamsJson: paramsJSON,
			RequiresParams:  append([]string(nil), n.RequiresParam...),
			ContinueOnError: n.ContinueOnErr, Optional: n.Optional,
			Kind: n.Kind, Condition: n.Condition, DelayMs: int32(n.DelayMs),
		})
	}
	for _, e := range def.Edges {
		out.Edges = append(out.Edges, &pb.PlaybookEdge{FromNode: e.From, ToNode: e.To, When: e.When})
	}
	return out
}

func playbookFromPB(in *pb.Playbook) (playbook.Playbook, error) {
	if in == nil {
		return playbook.Playbook{}, errors.New("playbook is required")
	}
	out := playbook.Playbook{
		ID: strings.TrimSpace(in.GetId()), Name: strings.TrimSpace(in.GetName()),
		Description: strings.TrimSpace(in.GetDescription()), ErrorPolicy: strings.TrimSpace(in.GetErrorPolicy()),
		MaxNoiseTier: int(in.GetMaxNoiseTier()),
	}
	if out.MaxNoiseTier < 0 || out.MaxNoiseTier > 3 {
		return playbook.Playbook{}, fmt.Errorf("max_noise_tier must be 0..3")
	}
	for _, n := range in.GetNodes() {
		if n == nil {
			return playbook.Playbook{}, errors.New("playbook contains nil node")
		}
		node := playbook.Node{
			ID: strings.TrimSpace(n.GetId()), CapabilityID: strings.TrimSpace(n.GetCapabilityId()),
			Label: strings.TrimSpace(n.GetLabel()), RequiresParam: append([]string(nil), n.GetRequiresParams()...),
			ContinueOnErr: n.GetContinueOnError(), Optional: n.GetOptional(),
			Kind: strings.TrimSpace(n.GetKind()), Condition: strings.TrimSpace(n.GetCondition()),
			DelayMs: int(n.GetDelayMs()),
		}
		raw := strings.TrimSpace(n.GetParamsJson())
		if raw != "" && raw != "null" {
			var params map[string]any
			if err := json.Unmarshal([]byte(raw), &params); err != nil {
				return playbook.Playbook{}, fmt.Errorf("node %q params_json is not a JSON object: %w", node.ID, err)
			}
			if len(params) > 0 {
				node.Params = params
			}
		}
		out.Nodes = append(out.Nodes, node)
	}
	for _, e := range in.GetEdges() {
		if e == nil {
			return playbook.Playbook{}, errors.New("playbook contains nil edge")
		}
		out.Edges = append(out.Edges, playbook.Edge{
			From: strings.TrimSpace(e.GetFromNode()), To: strings.TrimSpace(e.GetToNode()), When: strings.TrimSpace(e.GetWhen()),
		})
	}
	return out, nil
}

func runResultToPB(run playbook.RunResult) *pb.PlaybookRun {
	out := &pb.PlaybookRun{
		RunId: run.RunID, PlaybookId: run.PlaybookID, SessionId: run.SessionID, TraceId: run.TraceID,
		Order: append([]string{}, run.Order...), Submitted: int32(run.Submitted), Completed: int32(run.Completed),
		Failed: int32(run.Failed), Skipped: int32(run.Skipped), ActorKind: run.ActorKind, ActorId: run.ActorID,
		StartedAt: run.StartedAt, FinishedAt: run.FinishedAt,
	}
	for _, nr := range run.Results {
		out.Results = append(out.Results, &pb.PlaybookNodeResult{
			NodeId: nr.NodeID, CapabilityId: nr.CapabilityID, Status: nr.Status, TaskId: nr.TaskID,
			State: nr.State, Error: nr.Error, Warning: nr.Warning, Kind: nr.Kind,
		})
	}
	return out
}

func decodeRunParams(in map[string]string) (map[string]map[string]any, error) {
	out := make(map[string]map[string]any, len(in))
	for nodeID, raw := range in {
		nodeID = strings.TrimSpace(nodeID)
		if nodeID == "" {
			return nil, errors.New("params_json node id is empty")
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var params map[string]any
		if err := json.Unmarshal([]byte(raw), &params); err != nil {
			return nil, fmt.Errorf("params_json for node %q is not a JSON object: %w", nodeID, err)
		}
		out[nodeID] = params
	}
	return out, nil
}

func validatePlaybookRequiredParams(def playbook.Playbook, paramsByNode map[string]map[string]any) error {
	for _, n := range def.Nodes {
		if len(n.RequiresParam) == 0 {
			continue
		}
		supplied := paramsByNode[n.ID]
		for _, key := range n.RequiresParam {
			if _, exists := supplied[key]; exists {
				continue
			}
			if _, inDefault := n.Params[key]; inDefault {
				continue
			}
			return fmt.Errorf("节点 %s 缺少必填参数 %s", n.ID, key)
		}
	}
	return nil
}

// executePlaybook is the single governed execution path shared by the control
// RPC, the Web workbench endpoint and tests. Every step is submitted through
// CreateTask so policy/RoE/HITL/lease/envelope gates and actor attribution
// (including AI_AGENT for MCP certificates) are identical to manual tasks.
func (c *ControlServer) executePlaybook(ctx context.Context, actorID string, kind pb.ActorKind, priority uint32,
	pbID, sessionID string, paramsByNode map[string]map[string]any, waitDeps bool,
) (playbook.RunResult, playbook.Playbook, error) {
	repo := c.app.playbookRepository()
	if repo == nil {
		return playbook.RunResult{}, playbook.Playbook{}, status.Error(codes.Internal, "playbook repository unavailable")
	}
	pbID = strings.TrimSpace(pbID)
	sessionID = strings.TrimSpace(sessionID)
	if pbID == "" {
		return playbook.RunResult{}, playbook.Playbook{}, status.Error(codes.InvalidArgument, "playbook_id required")
	}
	if sessionID == "" {
		return playbook.RunResult{}, playbook.Playbook{}, status.Error(codes.InvalidArgument, "session_id required")
	}
	def, ok := repo.Lookup(pbID)
	if !ok {
		return playbook.RunResult{}, playbook.Playbook{}, status.Errorf(codes.NotFound, "unknown playbook %q", pbID)
	}
	if err := validatePlaybookRequiredParams(def, paramsByNode); err != nil {
		return playbook.RunResult{}, def, status.Error(codes.InvalidArgument, err.Error())
	}
	var opts []playbook.ExecuteOption
	if waitDeps && c.app.tasks != nil {
		opts = append(opts, playbook.WithDependencyWait(func(callCtx context.Context, taskID string) (string, error) {
			tk, terr := c.app.tasks.GetTask(callCtx, taskID)
			if terr != nil {
				return "", terr
			}
			return tk.GetState().String(), nil
		}, 200*time.Millisecond, 5*time.Minute))
	}
	res, err := playbook.Execute(ctx, def, sessionID, paramsByNode, func(callCtx context.Context, step playbook.SubmitRequest) (playbook.SubmitResponse, error) {
		resp, cerr := c.CreateTask(callCtx, &pb.CreateTaskRequest{
			SessionId: step.SessionID, CapabilityId: step.CapabilityID,
			ParamsJson: step.ParamsJSON, TraceId: step.TraceID,
		})
		if cerr != nil {
			st, ok := status.FromError(cerr)
			if ok {
				return playbook.SubmitResponse{}, errors.New(st.Message())
			}
			return playbook.SubmitResponse{}, cerr
		}
		tk := resp.GetTask()
		return playbook.SubmitResponse{TaskID: tk.GetTaskId(), State: tk.GetState().String()}, nil
	}, opts...)
	if err != nil {
		return playbook.RunResult{}, def, mapPlaybookError(err)
	}
	kindStr := playbookActorKind(kind)
	res.ActorKind = kindStr
	res.ActorID = actorID
	if err := repo.RecordRun(ctx, &res, kindStr, actorID); err != nil {
		return res, def, status.Errorf(codes.Internal, "persist playbook run: %v", err)
	}
	return res, def, nil
}

func mapPlaybookError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "playbook:") || strings.Contains(msg, "required"),
		strings.Contains(msg, "params_json"):
		return status.Error(codes.InvalidArgument, msg)
	default:
		return status.Error(codes.Internal, msg)
	}
}

func mapPlaybookRepoError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, playbook.ErrBuiltinImmutable):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, playbook.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	default:
		return status.Error(codes.InvalidArgument, err.Error())
	}
}

func (c *ControlServer) ListPlaybooks(ctx context.Context, _ *pb.ListPlaybooksRequest) (*pb.ListPlaybooksResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	repo := c.app.playbookRepository()
	resp := &pb.ListPlaybooksResponse{}
	if repo == nil {
		return nil, status.Error(codes.Internal, "playbook repository unavailable")
	}
	for _, def := range repo.List() {
		resp.Playbooks = append(resp.Playbooks, playbookToPB(def))
	}
	return resp, nil
}

func (c *ControlServer) GetPlaybook(ctx context.Context, req *pb.GetPlaybookRequest) (*pb.GetPlaybookResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	repo := c.app.playbookRepository()
	if repo == nil {
		return nil, status.Error(codes.Internal, "playbook repository unavailable")
	}
	def, ok := repo.Lookup(req.GetPlaybookId())
	if !ok {
		return nil, status.Errorf(codes.NotFound, "unknown playbook %q", req.GetPlaybookId())
	}
	return &pb.GetPlaybookResponse{Playbook: playbookToPB(def)}, nil
}

func (c *ControlServer) UpsertPlaybook(ctx context.Context, req *pb.UpsertPlaybookRequest) (*pb.UpsertPlaybookResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	def, err := playbookFromPB(req.GetPlaybook())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	repo := c.app.playbookRepository()
	if repo == nil {
		return nil, status.Error(codes.Internal, "playbook repository unavailable")
	}
	saved, err := repo.Upsert(ctx, def, playbookActorKind(kind), actorID, "")
	if err != nil {
		return nil, mapPlaybookRepoError(err)
	}
	return &pb.UpsertPlaybookResponse{Playbook: playbookToPB(saved)}, nil
}

func (c *ControlServer) DeletePlaybook(ctx context.Context, req *pb.DeletePlaybookRequest) (*pb.DeletePlaybookResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, _ := actorFromContext(ctx, operator)
	repo := c.app.playbookRepository()
	if repo == nil {
		return nil, status.Error(codes.Internal, "playbook repository unavailable")
	}
	if err := repo.Delete(ctx, req.GetPlaybookId(), playbookActorKind(kind), actorID, ""); err != nil {
		return nil, mapPlaybookRepoError(err)
	}
	return &pb.DeletePlaybookResponse{}, nil
}

func (c *ControlServer) RunPlaybook(ctx context.Context, req *pb.RunPlaybookRequest) (*pb.RunPlaybookResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	actorID, kind, priority := actorFromContext(ctx, operator)
	params, err := decodeRunParams(req.GetParamsJson())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	res, def, err := c.executePlaybook(ctx, actorID, kind, priority, req.GetPlaybookId(), req.GetSessionId(), params, req.GetWaitDependencies())
	if err != nil {
		return nil, err
	}
	return &pb.RunPlaybookResponse{PlaybookId: def.ID, Run: runResultToPB(res)}, nil
}

func (c *ControlServer) ListPlaybookRuns(ctx context.Context, req *pb.ListPlaybookRunsRequest) (*pb.ListPlaybookRunsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	repo := c.app.playbookRepository()
	if repo == nil {
		return nil, status.Error(codes.Internal, "playbook repository unavailable")
	}
	runs, err := repo.ListRuns(ctx, req.GetPlaybookId(), req.GetSessionId(), int(req.GetLimit()))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	vrfs, vrfErr := c.sessionVRFMap(ctx)
	if vrfErr != nil {
		return nil, status.Error(codes.Internal, vrfErr.Error())
	}
	resp := &pb.ListPlaybookRunsResponse{}
	for _, run := range runs {
		if !c.projectAllowed(ctx, vrfs[run.SessionID]) {
			continue
		}
		resp.Runs = append(resp.Runs, runResultToPB(run))
	}
	return resp, nil
}
