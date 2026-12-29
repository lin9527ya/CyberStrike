// Package playbook provides deterministic, zero-LLM DAG execution over
// registered capabilities. It enforces topological ordering, cycle rejection,
// static parameter validation and explicit per-step failure policies while
// leaving every submitted step subject to the normal policy/RoE/approval gates.
package playbook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/id"
)

const (
	PolicyContinueOnError = "continue_on_error"
	PolicyStopOnError     = "stop_on_error"
	maxPlaybookNodes      = 32
)

// Node is one capability step inside a Playbook DAG.
type Node struct {
	ID            string         `json:"id"`
	CapabilityID  string         `json:"capabilityId"`
	Label         string         `json:"label,omitempty"`
	Params        map[string]any `json:"params,omitempty"`
	RequiresParam []string       `json:"requiresParams,omitempty"`
	ContinueOnErr bool           `json:"continueOnError,omitempty"`
	Optional      bool           `json:"optional,omitempty"`
}

// Edge declares an ordering dependency: From must run before To.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Playbook is a deterministic capability DAG.
type Playbook struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	ErrorPolicy  string `json:"errorPolicy,omitempty"`
	Nodes        []Node `json:"nodes"`
	Edges        []Edge `json:"edges,omitempty"`
	MaxNoiseTier int    `json:"maxNoiseTier,omitempty"`
	// Builtin and UpdatedAt are populated by the persistent repository; built-in
	// playbooks are immutable and have UpdatedAt == 0.
	Builtin   bool  `json:"builtin,omitempty"`
	UpdatedAt int64 `json:"updatedAt,omitempty"`
}

// SubmitRequest is one capability task submission requested by Execute.
type SubmitRequest struct {
	PlaybookID   string
	TraceID      string
	NodeID       string
	SessionID    string
	CapabilityID string
	ParamsJSON   []byte
}

// SubmitResponse is the result of submitting a single step.
type SubmitResponse struct {
	TaskID string
	State  string
}

// SubmitFunc submits one step to the task engine / policy pipeline.
type SubmitFunc func(ctx context.Context, req SubmitRequest) (SubmitResponse, error)

// TaskStatusFunc snapshots the current state of a previously submitted task.
// When nil, Execute runs in submit-only mode (backward compatible with tests
// and callers that only enqueue steps). When supplied, nodes with dependents
// wait for their task to reach a terminal state before downstream nodes run.
type TaskStatusFunc func(ctx context.Context, taskID string) (string, error)

// ExecuteOption configures Execute behavior.
type ExecuteOption func(*executeOptions)

type executeOptions struct {
	status          TaskStatusFunc
	pollInterval    time.Duration
	waitTimeout     time.Duration
	continueOnErr   bool
	requireTerminal bool
}

// WithDependencyWait enables real DAG dependency waiting: after submitting a
// node with outgoing edges, Execute polls TaskStatusFunc until the task reaches
// a terminal state (or timeout) before running dependent nodes.
func WithDependencyWait(status TaskStatusFunc, pollInterval, waitTimeout time.Duration) ExecuteOption {
	return func(o *executeOptions) {
		o.status = status
		if pollInterval <= 0 {
			pollInterval = 200 * time.Millisecond
		}
		if waitTimeout <= 0 {
			waitTimeout = 5 * time.Minute
		}
		o.pollInterval = pollInterval
		o.waitTimeout = waitTimeout
	}
}

func isTerminalPlaybookState(state string) bool {
	s := strings.ToUpper(strings.TrimSpace(state))
	if strings.HasPrefix(s, "TASK_STATE_") {
		s = strings.TrimPrefix(s, "TASK_STATE_")
	}
	switch s {
	case "COMMITTED", "FAILED", "REJECTED_POLICY", "REJECTED_HUMAN", "INVALIDATED_STALE",
		"CANCELLED_LOCAL", "EXPIRED_TTL", "CANCELLED_ON_TARGET", "COMPLETED_AFTER_CANCEL",
		"CANCELLED_PREEMPTED", "UNCERTAIN_SESSION_LOST", "UNCERTAIN_MANUAL_CHECK":
		return true
	}
	return false
}

func isSuccessPlaybookState(state string) bool {
	s := strings.ToUpper(strings.TrimSpace(state))
	if strings.HasPrefix(s, "TASK_STATE_") {
		s = strings.TrimPrefix(s, "TASK_STATE_")
	}
	return s == "COMMITTED" || s == "COMPLETED_AFTER_CANCEL"
}

// NodeResult records the outcome of one node in topological execution.
type NodeResult struct {
	NodeID       string `json:"nodeId"`
	CapabilityID string `json:"capabilityId"`
	Status       string `json:"status"` // submitted | failed | skipped
	TaskID       string `json:"taskId,omitempty"`
	State        string `json:"state,omitempty"`
	Error        string `json:"error,omitempty"`
	Warning      string `json:"warning,omitempty"`
}

// RunResult summarizes one playbook execution pass.
type RunResult struct {
	RunID      string       `json:"runId,omitempty"`
	PlaybookID string       `json:"playbookId"`
	SessionID  string       `json:"sessionId"`
	TraceID    string       `json:"traceId"`
	Order      []string     `json:"order"`
	Submitted  int          `json:"submitted"`
	Failed     int          `json:"failed"`
	Skipped    int          `json:"skipped"`
	Results    []NodeResult `json:"results"`
	ActorKind  string       `json:"actorKind,omitempty"`
	ActorID    string       `json:"actorId,omitempty"`
	StartedAt  int64        `json:"startedAt,omitempty"`
	FinishedAt int64        `json:"finishedAt,omitempty"`
}

var (
	registryMu sync.RWMutex
	registry   = map[string]Playbook{}
)

func init() {
	for _, pb := range BuiltinPlaybooks() {
		_ = Register(pb)
	}
}

// BuiltinPlaybooks returns the deterministic built-in playbooks.
func BuiltinPlaybooks() []Playbook {
	return []Playbook{
		{
			ID:           "recon-5",
			Name:         "侦察 5 件套",
			Description:  "只读 L1/L2 基础侦察链：whoami → hostname → ps → netstat → sysinfo，结果自动归一化进世界模型。",
			ErrorPolicy:  PolicyContinueOnError,
			MaxNoiseTier: 2,
			Nodes: []Node{
				{ID: "whoami", CapabilityID: "linux.whoami", Label: "当前身份"},
				{ID: "hostname", CapabilityID: "linux.hostname", Label: "主机名"},
				{ID: "ps", CapabilityID: "linux.ps", Label: "进程列表"},
				{ID: "netstat", CapabilityID: "linux.netstat", Label: "网络监听"},
				{ID: "sysinfo", CapabilityID: "linux.sysinfo", Label: "系统信息"},
			},
			Edges: []Edge{
				{From: "whoami", To: "hostname"},
				{From: "hostname", To: "ps"},
				{From: "ps", To: "netstat"},
				{From: "netstat", To: "sysinfo"},
			},
		},
		{
			ID:           "persist-cred-audit",
			Name:         "持久化与凭据审计",
			Description:  "枚举本地账户 → 持久化机制 → 凭据线索（只读；cred_enum 结果自动脱敏且禁止 AI 使用）。",
			ErrorPolicy:  PolicyContinueOnError,
			MaxNoiseTier: 2,
			Nodes: []Node{
				{ID: "users", CapabilityID: "linux.users", Label: "本地账户"},
				{ID: "cron", CapabilityID: "linux.cron", Label: "持久化项"},
				{ID: "cred", CapabilityID: "linux.cred_enum", Label: "凭据线索（脱敏）", Optional: true},
			},
			Edges: []Edge{
				{From: "users", To: "cron"},
				{From: "cron", To: "cred"},
			},
		},
		{
			ID:           "port-probe",
			Name:         "定向端口探测",
			Description:  "对指定 target (host:port) 执行 TCP 连通性检查并记录 CAN_REACH 边。",
			ErrorPolicy:  PolicyStopOnError,
			MaxNoiseTier: 2,
			Nodes: []Node{
				{
					ID:            "port_check",
					CapabilityID:  "linux.port_check",
					Label:         "TCP 端口连通性",
					RequiresParam: []string{"target"},
				},
			},
		},
	}
}

// Register validates and registers a playbook definition.
func Register(pb Playbook) error {
	if err := Validate(pb); err != nil {
		return err
	}
	pb.ErrorPolicy = normalizePolicy(pb.ErrorPolicy)
	registryMu.Lock()
	registry[pb.ID] = clonePlaybook(pb)
	registryMu.Unlock()
	return nil
}

// Lookup returns a copy of a registered playbook.
func Lookup(id string) (Playbook, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	pb, ok := registry[strings.TrimSpace(id)]
	if !ok {
		return Playbook{}, false
	}
	return clonePlaybook(pb), true
}

// List returns all registered playbooks sorted by ID for deterministic output.
func List() []Playbook {
	registryMu.RLock()
	out := make([]Playbook, 0, len(registry))
	for _, pb := range registry {
		out = append(out, clonePlaybook(pb))
	}
	registryMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func clonePlaybook(pb Playbook) Playbook {
	cp := pb
	cp.Nodes = make([]Node, len(pb.Nodes))
	for i, n := range pb.Nodes {
		nc := n
		if n.Params != nil {
			nc.Params = make(map[string]any, len(n.Params))
			for k, v := range n.Params {
				nc.Params[k] = v
			}
		}
		if n.RequiresParam != nil {
			nc.RequiresParam = append([]string(nil), n.RequiresParam...)
		}
		cp.Nodes[i] = nc
	}
	cp.Edges = append([]Edge(nil), pb.Edges...)
	return cp
}

func normalizePolicy(policy string) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case PolicyStopOnError:
		return PolicyStopOnError
	default:
		return PolicyContinueOnError
	}
}

// Validate checks structural integrity, capability existence, static params,
// acyclicity and dependency consistency.
func Validate(pb Playbook) error {
	pbID := strings.TrimSpace(pb.ID)
	if pbID == "" {
		return errors.New("playbook: id required")
	}
	if len(pbID) > 64 {
		return errors.New("playbook: id too long")
	}
	if len(pb.Nodes) == 0 {
		return errors.New("playbook: at least one node required")
	}
	if len(pb.Nodes) > maxPlaybookNodes {
		return fmt.Errorf("playbook: node count %d exceeds limit %d", len(pb.Nodes), maxPlaybookNodes)
	}
	if len(pb.Edges) > maxPlaybookNodes*maxPlaybookNodes {
		return errors.New("playbook: too many edges")
	}
	nodeIDs := make(map[string]bool, len(pb.Nodes))
	for _, n := range pb.Nodes {
		nid := strings.TrimSpace(n.ID)
		if nid == "" {
			return errors.New("playbook: node id required")
		}
		if nodeIDs[nid] {
			return fmt.Errorf("playbook: duplicate node id %q", nid)
		}
		nodeIDs[nid] = true
		capID := strings.TrimSpace(n.CapabilityID)
		if capID == "" {
			return fmt.Errorf("playbook: node %q capability_id required", nid)
		}
		desc, ok := capability.Lookup(capID)
		if !ok {
			return fmt.Errorf("playbook: node %q references unknown capability %q", nid, capID)
		}
		if pb.MaxNoiseTier > 0 && int(desc.NoiseTier) > pb.MaxNoiseTier {
			return fmt.Errorf("playbook: node %q capability %q noise tier %d exceeds playbook max %d", nid, desc.ID, desc.NoiseTier, pb.MaxNoiseTier)
		}
		if len(n.RequiresParam) == 0 && !paramsHaveTemplate(n.Params) {
			rawParams := []byte("{}")
			if len(n.Params) > 0 {
				b, err := json.Marshal(n.Params)
				if err != nil {
					return fmt.Errorf("playbook: node %q params invalid: %w", nid, err)
				}
				rawParams = b
			}
			if err := capability.ValidateParams(desc, rawParams); err != nil {
				return fmt.Errorf("playbook: node %q params invalid: %w", nid, err)
			}
		}
	}
	for _, e := range pb.Edges {
		if !nodeIDs[e.From] {
			return fmt.Errorf("playbook: edge from unknown node %q", e.From)
		}
		if !nodeIDs[e.To] {
			return fmt.Errorf("playbook: edge to unknown node %q", e.To)
		}
		if e.From == e.To {
			return fmt.Errorf("playbook: self edge on node %q", e.From)
		}
	}
	if err := validatePlaybookTemplates(pb); err != nil {
		return err
	}
	if _, err := TopoOrder(pb); err != nil {
		return err
	}
	return nil
}

// TopoOrder returns nodes in deterministic Kahn topological order, preserving
// declaration order among ready nodes. It rejects cycles.
func TopoOrder(pb Playbook) ([]Node, error) {
	if len(pb.Nodes) == 0 {
		return nil, errors.New("playbook: empty nodes")
	}
	nodesByID := make(map[string]Node, len(pb.Nodes))
	orderIndex := make(map[string]int, len(pb.Nodes))
	indeg := make(map[string]int, len(pb.Nodes))
	children := make(map[string][]string, len(pb.Nodes))
	for i, n := range pb.Nodes {
		if n.ID == "" {
			return nil, errors.New("playbook: empty node id")
		}
		if _, dup := nodesByID[n.ID]; dup {
			return nil, fmt.Errorf("playbook: duplicate node %q", n.ID)
		}
		nodesByID[n.ID] = n
		orderIndex[n.ID] = i
		indeg[n.ID] = 0
	}
	for _, e := range pb.Edges {
		if _, ok := nodesByID[e.From]; !ok {
			return nil, fmt.Errorf("playbook: edge from unknown node %q", e.From)
		}
		if _, ok := nodesByID[e.To]; !ok {
			return nil, fmt.Errorf("playbook: edge to unknown node %q", e.To)
		}
		children[e.From] = append(children[e.From], e.To)
		indeg[e.To]++
	}
	ready := make([]string, 0, len(pb.Nodes))
	for _, n := range pb.Nodes {
		if indeg[n.ID] == 0 {
			ready = append(ready, n.ID)
		}
	}
	out := make([]Node, 0, len(pb.Nodes))
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return orderIndex[ready[i]] < orderIndex[ready[j]] })
		cur := ready[0]
		ready = ready[1:]
		out = append(out, nodesByID[cur])
		for _, child := range children[cur] {
			indeg[child]--
			if indeg[child] == 0 {
				ready = append(ready, child)
			}
		}
	}
	if len(out) != len(pb.Nodes) {
		return nil, errors.New("playbook: cycle detected in DAG")
	}
	return out, nil
}

// Execute runs a playbook in deterministic topological order against one
// session. Every step passes through submit (the normal policy/task engine).
// Pass WithDependencyWait to block on upstream task completion instead of
// submitting all nodes immediately.
func Execute(ctx context.Context, pb Playbook, sessionID string, paramsByNode map[string]map[string]any, submit SubmitFunc, opts ...ExecuteOption) (RunResult, error) {
	if submit == nil {
		return RunResult{}, errors.New("playbook: submitter required")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return RunResult{}, errors.New("playbook: session_id required")
	}
	eo := executeOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&eo)
		}
	}
	// Validate without failing when the caller supplied required params.
	checkPB := clonePlaybook(pb)
	for i := range checkPB.Nodes {
		if len(checkPB.Nodes[i].RequiresParam) > 0 {
			if supplied, ok := paramsByNode[checkPB.Nodes[i].ID]; ok && len(supplied) > 0 {
				merged := make(map[string]any, len(checkPB.Nodes[i].Params)+len(supplied))
				for k, v := range checkPB.Nodes[i].Params {
					merged[k] = v
				}
				for k, v := range supplied {
					merged[k] = v
				}
				checkPB.Nodes[i].Params = merged
				checkPB.Nodes[i].RequiresParam = nil
			}
		}
	}
	if err := Validate(checkPB); err != nil {
		return RunResult{}, err
	}
	order, err := TopoOrder(pb)
	if err != nil {
		return RunResult{}, err
	}
	hasChildren := make(map[string]bool, len(order))
	for _, edge := range pb.Edges {
		hasChildren[edge.From] = true
	}
	policy := normalizePolicy(pb.ErrorPolicy)
	traceID := id.New()
	result := RunResult{
		RunID:      id.New(),
		PlaybookID: pb.ID,
		SessionID:  sessionID,
		TraceID:    traceID,
		Order:      make([]string, 0, len(order)),
		Results:    make([]NodeResult, 0, len(order)),
		StartedAt:  time.Now().UTC().UnixMilli(),
	}
	// Track dependency results by node ID so upstream failures can propagate
	// to children (skipping non-optional children, while Optional/ContinueOnErr
	// nodes continue with a warning) and downstream nodes wait for upstream
	// terminal states when configured.
	nodeState := make(map[string]NodeResult, len(order))
	stopped := false
	for _, node := range order {
		result.Order = append(result.Order, node.ID)
		if stopped {
			result.Skipped++
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "skipped",
				Error: "skipped after earlier step failure (stop_on_error)",
			}
			result.Results = append(result.Results, nr)
			nodeState[node.ID] = nr
			continue
		}
		// Dependency gate: if any upstream node failed/was skipped, skip this
		// node unless it is explicitly Optional or ContinueOnErr (in which
		// case it still executes with a warning).
		depsFailed := upstreamFailure(pb, node, nodeState)
		upstreamWarning := ""
		if depsFailed != "" {
			if !node.Optional && !node.ContinueOnErr {
				nr := NodeResult{
					NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "skipped",
					Error: "upstream " + depsFailed,
				}
				result.Skipped++
				result.Results = append(result.Results, nr)
				nodeState[node.ID] = nr
				if policy == PolicyStopOnError {
					stopped = true
				}
				continue
			}
			upstreamWarning = "continued after upstream " + depsFailed
		}
		params, terr := resolveNodeParams(node.Params, paramsByNode[node.ID], nodeState)
		if terr != nil {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "failed",
				Error: terr.Error(), Warning: upstreamWarning,
			}
			markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
			continue
		}
		raw, err := json.Marshal(params)
		if err != nil {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "failed",
				Error: "marshal params: " + err.Error(), Warning: upstreamWarning,
			}
			markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
			continue
		}
		desc, ok := capability.Lookup(node.CapabilityID)
		if !ok {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "failed",
				Error: "unknown capability", Warning: upstreamWarning,
			}
			markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
			continue
		}
		if verr := capability.ValidateParams(desc, raw); verr != nil {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "failed",
				Error: verr.Error(), Warning: upstreamWarning,
			}
			markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
			continue
		}
		resp, serr := submit(ctx, SubmitRequest{
			PlaybookID:   pb.ID,
			TraceID:      traceID,
			NodeID:       node.ID,
			SessionID:    sessionID,
			CapabilityID: node.CapabilityID,
			ParamsJSON:   raw,
		})
		if serr != nil {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "failed",
				Error: serr.Error(), Warning: upstreamWarning,
			}
			markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
			continue
		}
		nr := NodeResult{
			NodeID: node.ID, CapabilityID: node.CapabilityID, Status: "submitted",
			TaskID: resp.TaskID, State: resp.State, Warning: upstreamWarning,
		}
		// If dependency waiting is configured and this node has children,
		// poll until the submitted task reaches a terminal state.
		if eo.status != nil && hasChildren[node.ID] && resp.TaskID != "" && !isTerminalPlaybookState(resp.State) {
			state, waitErr := waitTaskTerminal(ctx, eo, resp.TaskID)
			if waitErr != nil {
				nr.State = "WAIT_TIMEOUT"
				nr.Error = waitErr.Error()
				result.Failed++
				result.Results = append(result.Results, nr)
				nodeState[node.ID] = nr
				if policy == PolicyStopOnError && !node.Optional && !node.ContinueOnErr {
					stopped = true
				}
				continue
			}
			nr.State = state
			if !isSuccessPlaybookState(state) {
				nr.Error = "upstream task ended in " + state
				if node.Optional || node.ContinueOnErr {
					nr.Warning = "upstream task ended in " + state
				}
			}
		}
		if nr.Error != "" && !isSuccessPlaybookState(nr.State) && node.Optional {
			// Optional upstream failure counts as failed but does not block
			// remaining nodes under continue_on_error; under stop_on_error an
			// optional node's failure is also non-fatal to downstream.
		}
		result.Submitted++
		result.Results = append(result.Results, nr)
		nodeState[node.ID] = nr
	}
	result.FinishedAt = time.Now().UTC().UnixMilli()
	return result, nil
}

func markNodeFailure(result *RunResult, stopped *bool, nodeState map[string]NodeResult, node Node, nr NodeResult, policy string) {
	result.Failed++
	result.Results = append(result.Results, nr)
	nodeState[node.ID] = nr
	if policy == PolicyStopOnError && !node.Optional && !node.ContinueOnErr {
		*stopped = true
	}
}

func upstreamFailure(pb Playbook, node Node, nodeState map[string]NodeResult) string {
	for _, edge := range pb.Edges {
		if edge.To != node.ID {
			continue
		}
		up, ok := nodeState[edge.From]
		if !ok {
			continue
		}
		if up.Status == "failed" || up.Status == "skipped" {
			reason := edge.From
			if up.Error != "" {
				reason += ": " + up.Error
			}
			return reason
		}
		if up.Status == "submitted" && up.State != "" && isTerminalPlaybookState(up.State) && !isSuccessPlaybookState(up.State) {
			return edge.From + " ended in " + up.State
		}
	}
	return ""
}

func waitTaskTerminal(ctx context.Context, eo executeOptions, taskID string) (string, error) {
	deadline := time.Now().Add(eo.waitTimeout)
	ticker := time.NewTicker(eo.pollInterval)
	defer ticker.Stop()
	for {
		state, err := eo.status(ctx, taskID)
		if err != nil {
			return "", fmt.Errorf("wait task %s: %w", taskID, err)
		}
		if isTerminalPlaybookState(state) {
			return state, nil
		}
		if time.Now().After(deadline) {
			return state, fmt.Errorf("timed out waiting for task %s (state %s)", taskID, state)
		}
		select {
		case <-ctx.Done():
			return state, ctx.Err()
		case <-ticker.C:
		}
	}
}
