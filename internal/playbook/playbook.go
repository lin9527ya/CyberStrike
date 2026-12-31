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
	maxPlaybookDelayMs    = 300000 // 5 minutes per delay node

	NodeKindTask      = "task"
	NodeKindCondition = "condition"
	NodeKindDelay     = "delay"

	EdgeWhenAlways  = "always"
	EdgeWhenSuccess = "success"
	EdgeWhenFailure = "failure"
	EdgeWhenTrue    = "true"
	EdgeWhenFalse   = "false"
)

// Node is one step inside a Playbook DAG. Kind ""/"task" is a capability task
// submitted through the governed task pipeline. Kind "condition" evaluates a
// deterministic boolean expression over params and upstream node results and
// routes through true/false edges. Kind "delay" waits delay_ms (bounded by the
// context) before downstream nodes proceed.
type Node struct {
	ID            string         `json:"id"`
	CapabilityID  string         `json:"capabilityId"`
	Label         string         `json:"label,omitempty"`
	Params        map[string]any `json:"params,omitempty"`
	RequiresParam []string       `json:"requiresParams,omitempty"`
	ContinueOnErr bool           `json:"continueOnError,omitempty"`
	Optional      bool           `json:"optional,omitempty"`
	Kind          string         `json:"kind,omitempty"`
	Condition     string         `json:"condition,omitempty"`
	DelayMs       int            `json:"delayMs,omitempty"`
}

// Edge declares ordering/branch flow: From must run before To. When labels a
// branch trigger: ""/"always" (default: all default incoming edges must not
// fail), "success"/"failure" (task or delay sources) or "true"/"false"
// (condition sources). Nodes with labeled incoming edges run when any labeled
// edge matches.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	When string `json:"when,omitempty"`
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
	Status       string `json:"status"` // submitted | completed | failed | skipped
	TaskID       string `json:"taskId,omitempty"`
	State        string `json:"state,omitempty"`
	Error        string `json:"error,omitempty"`
	Warning      string `json:"warning,omitempty"`
	Kind         string `json:"kind,omitempty"`
}

// RunResult summarizes one playbook execution pass.
type RunResult struct {
	RunID      string       `json:"runId,omitempty"`
	PlaybookID string       `json:"playbookId"`
	SessionID  string       `json:"sessionId"`
	TraceID    string       `json:"traceId"`
	Order      []string     `json:"order"`
	Submitted  int          `json:"submitted"`
	Completed  int          `json:"completed,omitempty"`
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
	pb = normalizePlaybook(pb)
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

func parseNodeKind(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", NodeKindTask:
		return NodeKindTask, nil
	case NodeKindCondition:
		return NodeKindCondition, nil
	case NodeKindDelay:
		return NodeKindDelay, nil
	default:
		return "", fmt.Errorf("unsupported node kind %q (allowed: task, condition, delay)", raw)
	}
}

func canonicalNodeKind(parsed string) string {
	if parsed == NodeKindTask {
		return ""
	}
	return parsed
}

func parseEdgeWhen(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", EdgeWhenAlways:
		return EdgeWhenAlways, nil
	case EdgeWhenSuccess:
		return EdgeWhenSuccess, nil
	case EdgeWhenFailure:
		return EdgeWhenFailure, nil
	case EdgeWhenTrue:
		return EdgeWhenTrue, nil
	case EdgeWhenFalse:
		return EdgeWhenFalse, nil
	default:
		return "", fmt.Errorf("unsupported edge when %q (allowed: always, success, failure, true, false)", raw)
	}
}

func canonicalEdgeWhen(parsed string) string {
	if parsed == EdgeWhenAlways {
		return ""
	}
	return parsed
}

// normalizePlaybook returns a copy with canonical (lowercase/empty-default)
// kind, when and error policy values. Invalid values are preserved so Validate
// can report them.
func normalizePlaybook(pb Playbook) Playbook {
	cp := clonePlaybook(pb)
	cp.ErrorPolicy = normalizePolicy(cp.ErrorPolicy)
	for i := range cp.Nodes {
		if parsed, err := parseNodeKind(cp.Nodes[i].Kind); err == nil {
			cp.Nodes[i].Kind = canonicalNodeKind(parsed)
		} else {
			cp.Nodes[i].Kind = strings.ToLower(strings.TrimSpace(cp.Nodes[i].Kind))
		}
	}
	for i := range cp.Edges {
		if parsed, err := parseEdgeWhen(cp.Edges[i].When); err == nil {
			cp.Edges[i].When = canonicalEdgeWhen(parsed)
		} else {
			cp.Edges[i].When = strings.ToLower(strings.TrimSpace(cp.Edges[i].When))
		}
	}
	return cp
}

func nodeKindOf(n Node) string {
	if parsed, err := parseNodeKind(n.Kind); err == nil {
		return parsed
	}
	return NodeKindTask
}

// Validate checks structural integrity, capability existence, static params,
// control-flow node definitions, branch edge labels, acyclicity and
// dependency consistency.
func Validate(pb Playbook) error {
	pb = normalizePlaybook(pb)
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
	nodeKinds := make(map[string]string, len(pb.Nodes))
	totalDelayMs := 0
	for _, n := range pb.Nodes {
		nid := strings.TrimSpace(n.ID)
		if nid == "" {
			return errors.New("playbook: node id required")
		}
		if nodeIDs[nid] {
			return fmt.Errorf("playbook: duplicate node id %q", nid)
		}
		nodeIDs[nid] = true
		kind, kerr := parseNodeKind(n.Kind)
		if kerr != nil {
			return fmt.Errorf("playbook: node %q: %w", nid, kerr)
		}
		nodeKinds[nid] = kind
		switch kind {
		case NodeKindTask:
			if strings.TrimSpace(n.Condition) != "" {
				return fmt.Errorf("playbook: node %q condition is only allowed on condition nodes", nid)
			}
			if n.DelayMs != 0 {
				return fmt.Errorf("playbook: node %q delay_ms is only allowed on delay nodes", nid)
			}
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
		case NodeKindCondition:
			if strings.TrimSpace(n.CapabilityID) != "" {
				return fmt.Errorf("playbook: condition node %q must not set capability_id", nid)
			}
			if n.DelayMs != 0 {
				return fmt.Errorf("playbook: node %q delay_ms is only allowed on delay nodes", nid)
			}
			cond := strings.TrimSpace(n.Condition)
			if cond == "" {
				return fmt.Errorf("playbook: condition node %q requires condition", nid)
			}
			if len(cond) > maxConditionLength {
				return fmt.Errorf("playbook: condition node %q condition exceeds %d characters", nid, maxConditionLength)
			}
			if len(n.Params) > 0 {
				if _, err := json.Marshal(n.Params); err != nil {
					return fmt.Errorf("playbook: node %q params invalid: %w", nid, err)
				}
			}
		case NodeKindDelay:
			if strings.TrimSpace(n.CapabilityID) != "" {
				return fmt.Errorf("playbook: delay node %q must not set capability_id", nid)
			}
			if strings.TrimSpace(n.Condition) != "" {
				return fmt.Errorf("playbook: delay node %q must not set condition", nid)
			}
			if len(n.Params) > 0 || len(n.RequiresParam) > 0 {
				return fmt.Errorf("playbook: delay node %q does not accept params", nid)
			}
			if n.DelayMs < 1 || n.DelayMs > maxPlaybookDelayMs {
				return fmt.Errorf("playbook: delay node %q delay_ms must be 1..%d", nid, maxPlaybookDelayMs)
			}
			totalDelayMs += n.DelayMs
			if totalDelayMs > maxPlaybookDelayMs {
				return fmt.Errorf("playbook: total delay %d ms exceeds limit %d ms", totalDelayMs, maxPlaybookDelayMs)
			}
		}
	}
	outgoing := make(map[string]int, len(pb.Nodes))
	incomingLabeled := make(map[string]int, len(pb.Nodes))
	incomingDefault := make(map[string]int, len(pb.Nodes))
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
		when, werr := parseEdgeWhen(e.When)
		if werr != nil {
			return fmt.Errorf("playbook: edge %s->%s: %w", e.From, e.To, werr)
		}
		srcKind := nodeKinds[e.From]
		if srcKind == NodeKindCondition {
			if when != EdgeWhenTrue && when != EdgeWhenFalse {
				return fmt.Errorf("playbook: edge from condition node %q must use when=true or false", e.From)
			}
		} else if when == EdgeWhenTrue || when == EdgeWhenFalse {
			return fmt.Errorf("playbook: edge from %s node %q cannot use when=%s", srcKind, e.From, when)
		}
		outgoing[e.From]++
		if when == EdgeWhenAlways {
			incomingDefault[e.To]++
		} else {
			incomingLabeled[e.To]++
		}
	}
	for _, n := range pb.Nodes {
		if nodeKinds[n.ID] == NodeKindCondition && outgoing[n.ID] == 0 {
			return fmt.Errorf("playbook: condition node %q requires at least one true/false outgoing edge", n.ID)
		}
		if incomingLabeled[n.ID] > 0 && incomingDefault[n.ID] > 0 {
			return fmt.Errorf("playbook: node %q mixes labeled and default incoming edges", n.ID)
		}
	}
	for _, n := range pb.Nodes {
		if nodeKinds[n.ID] == NodeKindCondition {
			if err := validateConditionExpression(strings.TrimSpace(n.Condition), n.ID, pb); err != nil {
				return fmt.Errorf("playbook: node %q condition: %w", n.ID, err)
			}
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
// session. Task nodes pass through submit (the normal policy/task engine);
// condition nodes evaluate deterministic boolean expressions locally and delay
// nodes wait bounded timers without submitting anything. Pass
// WithDependencyWait to block on upstream task completion instead of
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
	pb = normalizePlaybook(pb)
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
	nodeState := make(map[string]NodeResult, len(order))
	stopped := false
	for _, node := range order {
		result.Order = append(result.Order, node.ID)
		if stopped {
			result.Skipped++
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Kind: nodeResultKind(node),
				Status: "skipped", Error: "skipped after earlier step failure (stop_on_error)",
			}
			result.Results = append(result.Results, nr)
			nodeState[node.ID] = nr
			continue
		}
		allow, upstreamWarning, skipReason, stopOnSkip := evaluateIncomingGates(pb, node, nodeState)
		if !allow {
			nr := NodeResult{
				NodeID: node.ID, CapabilityID: node.CapabilityID, Kind: nodeResultKind(node),
				Status: "skipped", Error: skipReason,
			}
			result.Skipped++
			result.Results = append(result.Results, nr)
			nodeState[node.ID] = nr
			if stopOnSkip && policy == PolicyStopOnError {
				stopped = true
			}
			continue
		}
		switch nodeKindOf(node) {
		case NodeKindCondition:
			params, terr := resolveNodeParams(node.Params, paramsByNode[node.ID], nodeState)
			if terr != nil {
				nr := NodeResult{
					NodeID: node.ID, Kind: NodeKindCondition, Status: "failed",
					Error: "resolve condition params: " + terr.Error(), Warning: upstreamWarning,
				}
				markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
				continue
			}
			condResult, cerr := evalConditionExpression(strings.TrimSpace(node.Condition), conditionEvalEnv{
				Params: params, NodeState: nodeState,
			})
			if cerr != nil {
				nr := NodeResult{
					NodeID: node.ID, Kind: NodeKindCondition, Status: "failed",
					Error: "condition: " + cerr.Error(), Warning: upstreamWarning,
				}
				markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
				continue
			}
			state := "false"
			if condResult {
				state = "true"
			}
			nr := NodeResult{
				NodeID: node.ID, Kind: NodeKindCondition, Status: "completed",
				State: state, Warning: upstreamWarning,
			}
			result.Completed++
			result.Results = append(result.Results, nr)
			nodeState[node.ID] = nr
			continue
		case NodeKindDelay:
			if derr := waitPlaybookDelay(ctx, node.DelayMs); derr != nil {
				nr := NodeResult{
					NodeID: node.ID, Kind: NodeKindDelay, Status: "failed",
					Error: "delay canceled: " + derr.Error(), Warning: upstreamWarning,
				}
				markNodeFailure(&result, &stopped, nodeState, node, nr, policy)
				continue
			}
			nr := NodeResult{
				NodeID: node.ID, Kind: NodeKindDelay, Status: "completed",
				State: "completed", Warning: upstreamWarning,
			}
			result.Completed++
			result.Results = append(result.Results, nr)
			nodeState[node.ID] = nr
			continue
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
		result.Submitted++
		result.Results = append(result.Results, nr)
		nodeState[node.ID] = nr
	}
	result.FinishedAt = time.Now().UTC().UnixMilli()
	return result, nil
}

func nodeResultKind(n Node) string {
	kind := nodeKindOf(n)
	if kind == NodeKindTask {
		return ""
	}
	return kind
}

func waitPlaybookDelay(ctx context.Context, delayMs int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func markNodeFailure(result *RunResult, stopped *bool, nodeState map[string]NodeResult, node Node, nr NodeResult, policy string) {
	result.Failed++
	result.Results = append(result.Results, nr)
	nodeState[node.ID] = nr
	if policy == PolicyStopOnError && !node.Optional && !node.ContinueOnErr {
		*stopped = true
	}
}

// evaluateIncomingGates decides whether a node is eligible to execute based
// on its incoming edges. Nodes with no incoming edges always run. Nodes with
// only labeled edges (condition branches or success/failure triggers) run when
// any edge matches. Nodes with only default "always" edges preserve the
// original AND-style dependency behavior: all upstream nodes must succeed;
// failed/skipped upstreams skip the node unless it is optional or
// continue_on_error (then it runs with a warning).
func evaluateIncomingGates(pb Playbook, node Node, nodeState map[string]NodeResult) (allow bool, warning string, skipReason string, stopOnSkip bool) {
	var incoming []Edge
	for _, e := range pb.Edges {
		if e.To == node.ID {
			incoming = append(incoming, e)
		}
	}
	if len(incoming) == 0 {
		return true, "", "", false
	}
	labeled := 0
	for _, e := range incoming {
		if isLabeledEdge(e) {
			labeled++
		}
	}
	if labeled > 0 {
		for _, e := range incoming {
			if edgeMatchesSource(e, nodeState[e.From]) {
				return true, "", "", false
			}
		}
		return false, "", "no matching incoming branch condition", false
	}
	failedReason := ""
	for _, e := range incoming {
		up, ok := nodeState[e.From]
		if !ok {
			continue
		}
		detail := playbookFailureDetail(up)
		if detail == "" {
			continue
		}
		if failedReason == "" {
			if strings.HasPrefix(detail, "ended in ") {
				failedReason = e.From + " " + detail
			} else if detail != "" {
				failedReason = e.From + ": " + detail
			} else {
				failedReason = e.From
			}
		}
	}
	if failedReason == "" {
		return true, "", "", false
	}
	if node.Optional || node.ContinueOnErr {
		return true, "continued after upstream " + failedReason, "", false
	}
	return false, "", "upstream " + failedReason, true
}

func isLabeledEdge(e Edge) bool {
	when, err := parseEdgeWhen(e.When)
	if err != nil {
		return strings.TrimSpace(e.When) != ""
	}
	return when != EdgeWhenAlways
}

func edgeMatchesSource(e Edge, up NodeResult) bool {
	when, err := parseEdgeWhen(e.When)
	if err != nil {
		return false
	}
	switch when {
	case EdgeWhenTrue:
		return up.Status == "completed" && up.State == "true"
	case EdgeWhenFalse:
		return up.Status == "completed" && up.State == "false"
	case EdgeWhenSuccess:
		return playbookOutcomeSuccess(up)
	case EdgeWhenFailure:
		return playbookOutcomeFailure(up)
	}
	return false
}

func playbookOutcomeSuccess(nr NodeResult) bool {
	switch nr.Status {
	case "completed":
		return nr.State == "completed" || nr.State == "true"
	case "submitted":
		if nr.State != "" && isTerminalPlaybookState(nr.State) {
			return isSuccessPlaybookState(nr.State)
		}
		if nr.Error != "" {
			return false
		}
		if nr.State == "WAIT_TIMEOUT" {
			return false
		}
		return true
	}
	return false
}

func playbookOutcomeFailure(nr NodeResult) bool {
	switch nr.Status {
	case "failed":
		return true
	case "submitted":
		if nr.State != "" && isTerminalPlaybookState(nr.State) {
			return !isSuccessPlaybookState(nr.State)
		}
		if nr.State == "WAIT_TIMEOUT" || nr.Error != "" {
			return true
		}
	}
	return false
}

func playbookFailureDetail(nr NodeResult) string {
	switch nr.Status {
	case "failed":
		if nr.Error != "" {
			return nr.Error
		}
		return "failed"
	case "skipped":
		if nr.Error != "" {
			return nr.Error
		}
		return "skipped"
	case "submitted":
		if nr.State != "" && isTerminalPlaybookState(nr.State) && !isSuccessPlaybookState(nr.State) {
			return "ended in " + nr.State
		}
		if nr.State == "WAIT_TIMEOUT" || nr.Error != "" {
			if nr.Error != "" {
				return nr.Error
			}
			return "WAIT_TIMEOUT"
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
