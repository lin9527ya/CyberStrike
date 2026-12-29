package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/mcp"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

type ToolInvoker interface {
	ListTools(ctx context.Context) ([]mcp.Tool, error)
	Invoke(ctx context.Context, name string, args map[string]any) (map[string]any, error)
}

type RuntimeConfig struct {
	AgentID         string
	Role            roles.Role
	Goal            string
	VRF             string
	DataDir         string
	StateKey        []byte
	Tools           ToolInvoker
	Router          *ModelRouter
	Budget          Budget
	MaxScratchpad   int
	WaitTimeout     time.Duration
	StrictLocal     bool
	ResumeSuspended bool
	Now             func() time.Time
	Logger          *slog.Logger
}

type Runtime struct {
	cfg    RuntimeConfig
	store  *CheckpointStore
	ledger *TrajectoryLedger
	now    func() time.Time
}

func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	if !roles.Valid(string(cfg.Role)) {
		return nil, fmt.Errorf("ai: invalid role %q", cfg.Role)
	}
	if strings.TrimSpace(cfg.AgentID) == "" {
		cfg.AgentID = "agent-" + string(cfg.Role)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, errors.New("ai: data-dir required")
	}
	if cfg.Tools == nil {
		return nil, errors.New("ai: tool invoker required")
	}
	if cfg.Router == nil {
		return nil, errors.New("ai: model router required")
	}
	if cfg.Budget.MaxSteps <= 0 {
		cfg.Budget.MaxSteps = 20
	}
	if cfg.Budget.MaxNoProgress <= 0 {
		cfg.Budget.MaxNoProgress = 3
	}
	if cfg.MaxScratchpad <= 0 {
		cfg.MaxScratchpad = 16
	}
	if cfg.WaitTimeout <= 0 {
		cfg.WaitTimeout = 25 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	store := &CheckpointStore{Dir: cfg.DataDir, Key: append([]byte(nil), cfg.StateKey...)}
	ledger, err := OpenTrajectoryWithKey(cfg.DataDir, cfg.AgentID, cfg.StateKey)
	if err != nil {
		return nil, err
	}
	return &Runtime{cfg: cfg, store: store, ledger: ledger, now: cfg.Now}, nil
}

func (r *Runtime) Checkpoint() (*Checkpoint, error) {
	cp, err := r.store.Load(r.cfg.AgentID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return cp, err
}

func (r *Runtime) Trajectory() ([]TrajectoryEntry, error) { return r.ledger.Entries() }

func (r *Runtime) maxScratch() int { return r.cfg.MaxScratchpad }

func appendScratch(scratch []string, entry string, max int) []string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return scratch
	}
	if len(entry) > 4000 {
		entry = entry[:4000] + "...truncated"
	}
	scratch = append(scratch, entry)
	if max > 0 && len(scratch) > max {
		scratch = scratch[len(scratch)-max:]
	}
	return scratch
}

func (r *Runtime) loadOrCreate() (*Checkpoint, error) {
	cp, err := r.store.Load(r.cfg.AgentID)
	if err == nil {
		if cp.Role == "" {
			cp.Role = r.cfg.Role
		}
		if cp.Role != r.cfg.Role {
			return nil, fmt.Errorf("ai: checkpoint role %s mismatches runtime role %s", cp.Role, r.cfg.Role)
		}
		if cp.Goal == "" && r.cfg.Goal != "" {
			cp.Goal = r.cfg.Goal
		}
		if cp.VRF == "" {
			cp.VRF = r.cfg.VRF
		}
		if cp.Tickets == nil {
			cp.Tickets = map[string]TicketState{}
		}
		return cp, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	now := r.now()
	return &Checkpoint{
		Version: 1, AgentID: r.cfg.AgentID, Role: r.cfg.Role, Goal: r.cfg.Goal, VRF: r.cfg.VRF,
		Status: StatusReady, Tickets: map[string]TicketState{}, CreatedAt: now, UpdatedAt: now,
	}, nil
}

func (r *Runtime) record(e TrajectoryEntry) {
	e.AgentID = r.cfg.AgentID
	if e.Role == "" {
		e.Role = string(r.cfg.Role)
	}
	if e.Time == "" {
		e.Time = r.now().UTC().Format(time.RFC3339Nano)
	}
	if err := r.ledger.Append(e); err != nil {
		r.cfg.Logger.Warn("trajectory append failed", "err", err)
	}
}

func (r *Runtime) save(cp *Checkpoint) error {
	cp.UpdatedAt = r.now()
	return r.store.Save(cp)
}

func (r *Runtime) suspend(cp *Checkpoint, reason string) (*Checkpoint, error) {
	cp.Status = StatusSuspended
	cp.SuspendReason = reason
	r.record(TrajectoryEntry{Event: "suspended", Step: cp.Steps, Error: reason,
		WorldVersion: cp.LastWorldVersion, PromptTokens: cp.PromptTokens, CompletionToken: cp.CompletionTokens, CostMicros: cp.CostMicros})
	return cp, r.save(cp)
}

func isTerminalStatus(status string) bool {
	switch strings.TrimPrefix(status, "TASK_STATE_") {
	case "COMMITTED", "REJECTED_POLICY", "REJECTED_HUMAN", "INVALIDATED_STALE", "CANCELLED_LOCAL",
		"EXPIRED_TTL", "UNCERTAIN_MANUAL_CHECK", "CANCELLED_ON_TARGET", "COMPLETED_AFTER_CANCEL", "FAILED", "CANCELLED_PREEMPTED":
		return true
	default:
		return false
	}
}

func ticketFromInvocation(tool string, result map[string]any) (map[string]any, bool) {
	if result == nil || !(strings.HasPrefix(tool, "cap_") || strings.HasPrefix(tool, "capability_")) {
		return nil, false
	}
	if strAny(result["ticket_id"]) == "" || strAny(result["status"]) == "" {
		return nil, false
	}
	return result, true
}

// normalizeResult round-trips an in-process MCP tool result through JSON so
// Go-native slice/map types ([]map[string]any, []eventView, ...) match the
// external JSON-RPC representation the runtime expects.
func normalizeResult(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return m
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return m
	}
	return out
}

func removePending(pending []TicketState, settled map[string]bool) []TicketState {
	out := pending[:0]
	for _, t := range pending {
		if !settled[t.TicketID] {
			out = append(out, t)
		}
	}
	return out
}

var cleanupDescRE = regexp.MustCompile(`cleanup=([A-Za-z0-9_.-]+)`)

func cleanupFromTools(tools []mcp.Tool, toolName string) string {
	for _, t := range tools {
		if t.Name == toolName {
			if m := cleanupDescRE.FindStringSubmatch(t.Description); len(m) == 2 {
				return m[1]
			}
		}
	}
	return ""
}

// ParseDecision accepts either an OpenAI tool_calls response or a JSON object
// in the content field (optionally wrapped in markdown fences).
func ParseDecision(resp CompletionResponse) (ModelDecision, error) {
	var d ModelDecision
	if len(resp.ToolCalls) > 0 {
		tc := resp.ToolCalls[0]
		d.Action = "tool_call"
		d.Tool = tc.Name
		d.Arguments = tc.Arguments
		content := strings.TrimSpace(resp.Content)
		if content != "" {
			if parsed, err := parseDecisionJSON(content); err == nil {
				d.Hypothesis = parsed.Hypothesis
				d.Reason = parsed.Reason
				d.ExpectedBenefit = parsed.ExpectedBenefit
				d.Evidence = parsed.Evidence
			}
		}
		if d.Hypothesis == "" {
			d.Hypothesis = "tool call: " + tc.Name
		}
		if d.Tool == "" {
			return d, errors.New("ai: tool call missing name")
		}
		return d, nil
	}
	if strings.TrimSpace(resp.Content) == "" {
		return d, errors.New("ai: empty model response")
	}
	parsed, err := parseDecisionJSON(resp.Content)
	if err != nil {
		return d, err
	}
	return parsed, nil
}

func parseDecisionJSON(content string) (ModelDecision, error) {
	s := strings.TrimSpace(content)
	s = strings.TrimPrefix(s, "```json")
	s = strings.TrimPrefix(s, "```JSON")
	s = strings.TrimPrefix(s, "```")
	s = strings.TrimSuffix(s, "```")
	s = strings.TrimSpace(s)
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start < 0 || end <= start {
		return ModelDecision{}, errors.New("ai: model response is not a JSON object")
	}
	var d ModelDecision
	if err := json.Unmarshal([]byte(s[start:end+1]), &d); err != nil {
		return ModelDecision{}, fmt.Errorf("ai: invalid decision JSON: %w", err)
	}
	action := strings.ToLower(strings.TrimSpace(d.Action))
	switch action {
	case "", "tool_call", "tool", "call":
		if d.Tool != "" {
			d.Action = "tool_call"
		} else if action == "" {
			d.Action = "stop"
		} else {
			return ModelDecision{}, errors.New("ai: tool_call decision missing tool")
		}
	case "stop", "finish", "done", "complete":
		d.Action = "stop"
	default:
		return ModelDecision{}, fmt.Errorf("ai: unsupported decision action %q", d.Action)
	}
	if d.Action == "tool_call" && strings.TrimSpace(d.Tool) == "" {
		return ModelDecision{}, errors.New("ai: tool_call decision missing tool")
	}
	if d.Arguments == nil {
		d.Arguments = map[string]any{}
	}
	return d, nil
}

// Run executes the bounded orchestration loop until the agent completes, is
// suspended, or ctx is cancelled.
func (r *Runtime) Run(ctx context.Context) (*Checkpoint, error) {
	cp, err := r.loadOrCreate()
	if err != nil {
		return nil, err
	}
	if cp.Status == StatusCompleted {
		return cp, nil
	}
	if cp.Status == StatusSuspended && !r.cfg.ResumeSuspended {
		return cp, nil
	}
	if cp.Status == StatusSuspended && r.cfg.ResumeSuspended {
		cp.Status = StatusReady
		cp.SuspendReason = ""
		cp.ConsecutiveNoProgress = 0
	}
	if cp.Status == "" {
		cp.Status = StatusReady
	}
	if err := r.save(cp); err != nil {
		return cp, err
	}
	for {
		if err := ctx.Err(); err != nil {
			_ = r.save(cp)
			return cp, err
		}
		// Budget gate before another model call.
		if reason, over := r.cfg.Budget.Exceeded(cp.Steps, cp.PromptTokens+cp.CompletionTokens, cp.CostMicros); over {
			return r.suspend(cp, reason)
		}
		if cp.Status == StatusParked {
			if len(cp.PendingTickets) == 0 {
				cp.Status = StatusReady
				if err := r.save(cp); err != nil {
					return cp, err
				}
			} else {
				woke, werr := r.parkAndWait(ctx, cp)
				if werr != nil {
					_ = r.save(cp)
					return cp, werr
				}
				if err := r.save(cp); err != nil {
					return cp, err
				}
				if !woke {
					continue
				}
				continue
			}
		}
		tools, err := r.cfg.Tools.ListTools(ctx)
		if err != nil {
			r.record(TrajectoryEntry{Event: "tools_error", Error: err.Error(), Step: cp.Steps})
			return cp, fmt.Errorf("ai: list tools: %w", err)
		}
		projection, err := r.cfg.Tools.Invoke(ctx, "query_world_graph", map[string]any{"vrf_id": cp.VRF})
		if err != nil {
			r.record(TrajectoryEntry{Event: "projection_error", Error: err.Error(), Step: cp.Steps})
			return cp, fmt.Errorf("ai: world projection: %w", err)
		}
		if wv, ok := asUint64(projection["world_version"]); ok {
			cp.LastWorldVersion = wv
		}
		prompt, err := BuildPrompt(cp.Role, cp.Goal, SortedConstraints(cp.Constraints), tools, projection, cp.Scratchpad)
		if err != nil {
			return cp, err
		}
		tier := defaultTier(cp.Role)
		req := CompletionRequest{
			AgentID: cp.AgentID, Role: cp.Role, Tier: tier,
			LocalOnly: r.cfg.StrictLocal || cp.Role == roles.OfflineAnalyst,
			Messages: []ChatMessage{
				{Role: "system", Content: prompt.StaticPrefix + prompt.Background},
				{Role: "user", Content: prompt.Tail},
			},
			MaxOutputTokens: 1024,
		}
		resp, err := r.cfg.Router.Complete(ctx, req)
		if err != nil {
			r.record(TrajectoryEntry{Event: "model_error", InputHash: prompt.InputHash, Step: cp.Steps, Error: err.Error()})
			cp.ConsecutiveNoProgress++
			if cp.ConsecutiveNoProgress >= r.cfg.Budget.MaxNoProgress {
				return r.suspend(cp, "model.unavailable")
			}
			if saveErr := r.save(cp); saveErr != nil {
				return cp, saveErr
			}
			return cp, fmt.Errorf("ai: model completion: %w", err)
		}
		cp.ModelCalls++
		cp.PromptTokens += resp.PromptTokens
		cp.CompletionTokens += resp.CompletionTokens
		cp.CostMicros += resp.CostMicros
		cp.LastModel = resp.Endpoint + "/" + resp.Model
		cp.Steps++
		decision, derr := ParseDecision(resp)
		if derr != nil {
			cp.Scratchpad = appendScratch(cp.Scratchpad, "model_output_error: "+derr.Error(), r.maxScratch())
			cp.ConsecutiveNoProgress++
			r.record(TrajectoryEntry{Event: "model_parse_error", InputHash: prompt.InputHash, Step: cp.Steps,
				Model: cp.LastModel, Error: derr.Error(), PromptTokens: resp.PromptTokens, CompletionToken: resp.CompletionTokens, CostMicros: resp.CostMicros})
			if cp.ConsecutiveNoProgress >= r.cfg.Budget.MaxNoProgress {
				return r.suspend(cp, "no_progress.model_parse")
			}
			if err := r.save(cp); err != nil {
				return cp, err
			}
			continue
		}
		r.record(TrajectoryEntry{Event: "model_decision", InputHash: prompt.InputHash, Step: cp.Steps, Model: cp.LastModel,
			Hypothesis: decision.Hypothesis, Tool: decision.Tool, Arguments: decision.Arguments,
			PromptTokens: resp.PromptTokens, CompletionToken: resp.CompletionTokens, CostMicros: resp.CostMicros,
			WorldVersion: cp.LastWorldVersion})
		if decision.Action == "stop" {
			cp.Status = StatusCompleted
			cp.SuspendReason = ""
			r.record(TrajectoryEntry{Event: "stop", Step: cp.Steps, Hypothesis: decision.Hypothesis, Model: cp.LastModel,
				WorldVersion: cp.LastWorldVersion})
			return cp, r.save(cp)
		}
		// Enforce budgets before executing any tool action.
		if reason, over := r.cfg.Budget.Exceeded(cp.Steps, cp.PromptTokens+cp.CompletionTokens, cp.CostMicros); over {
			return r.suspend(cp, reason)
		}
		compiler := &Compiler{Role: cp.Role}
		compiled, cerr := compiler.Compile(decision, tools)
		if cerr != nil {
			cp.Scratchpad = appendScratch(cp.Scratchpad, "preflight_rejected: "+cerr.Error(), r.maxScratch())
			cp.ConsecutiveNoProgress++
			r.record(TrajectoryEntry{Event: "preflight_rejected", Step: cp.Steps, Tool: decision.Tool,
				Arguments: decision.Arguments, Error: cerr.Error()})
			if cp.ConsecutiveNoProgress >= r.cfg.Budget.MaxNoProgress {
				return r.suspend(cp, "no_progress.preflight")
			}
			if err := r.save(cp); err != nil {
				return cp, err
			}
			continue
		}
		result, ierr := r.cfg.Tools.Invoke(ctx, compiled.Tool, compiled.Args)
		if ierr == nil {
			result = normalizeResult(result)
		}
		if ierr != nil {
			cp.Scratchpad = appendScratch(cp.Scratchpad, "tool_error "+compiled.Tool+": "+ierr.Error(), r.maxScratch())
			cp.ConsecutiveNoProgress++
			r.record(TrajectoryEntry{Event: "tool_error", Step: cp.Steps, Tool: compiled.Tool, Arguments: compiled.Args,
				Error: ierr.Error(), InputHash: compiled.Input})
			if ctx.Err() != nil {
				_ = r.save(cp)
				return cp, ctx.Err()
			}
			if cp.ConsecutiveNoProgress >= r.cfg.Budget.MaxNoProgress {
				return r.suspend(cp, "no_progress.tool_error")
			}
			if err := r.save(cp); err != nil {
				return cp, err
			}
			continue
		}
		if ticket, ok := ticketFromInvocation(compiled.Tool, result); ok {
			ts := ticketStateFromMap(ticket)
			if ts.SubmittedAt == "" {
				if timing, ok := ticket["timing"].(map[string]any); ok {
					ts.SubmittedAt = strAny(timing["submitted_at"])
				}
			}
			if ts.Status != "" {
				cp.Tickets[ts.TicketID] = ts
			}
			r.record(TrajectoryEntry{Event: "ticket_submitted", Step: cp.Steps, Tool: compiled.Tool, Arguments: compiled.Args,
				TicketID: ts.TicketID, Status: ts.Status, InputHash: compiled.Input})
			if isTerminalStatus(ts.Status) {
				cp.Constraints = ApplyTicketFeedback(cp.Constraints, ticket)
				cp.Scratchpad = appendScratch(cp.Scratchpad, "ticket "+ts.TicketID+" "+ts.Status+": "+compactResult(ticket, 1500), r.maxScratch())
				cp.ConsecutiveNoProgress = 0
				if err := r.save(cp); err != nil {
					return cp, err
				}
				continue
			}
			// Non-terminal ticket -> park immediately, zero token spend while
			// waiting for target sleep/approval/events.
			found := false
			for _, p := range cp.PendingTickets {
				if p.TicketID == ts.TicketID {
					found = true
					break
				}
			}
			if !found {
				cp.PendingTickets = append(cp.PendingTickets, ts)
			}
			cp.Status = StatusParked
			cp.ConsecutiveNoProgress = 0
			if ts.Status == "TASK_STATE_PENDING_APPROVAL" || ts.Status == "PENDING_APPROVAL" {
				card := BuildApprovalCard(cp.AgentID, cp.Role, decision, ticket, r.now())
				card.CleanupRecipe = cleanupFromTools(tools, compiled.Tool)
				cp.ApprovalCards = append(cp.ApprovalCards, card)
				r.record(TrajectoryEntry{Event: "approval_card", Step: cp.Steps, TicketID: ts.TicketID,
					Status: ts.Status, ApprovalCard: &card, Tool: compiled.Tool})
			}
			r.record(TrajectoryEntry{Event: "ticket_pending", Step: cp.Steps, TicketID: ts.TicketID,
				Status: ts.Status, Wakeup: "PARK_UNTIL_EVENT"})
			if err := r.save(cp); err != nil {
				return cp, err
			}
			continue
		}
		// Read-only tool result: loop/progress detection.
		digest := sha256Hex([]byte(compactResult(result, 0)))
		if digest == cp.LastResultHash {
			cp.ConsecutiveNoProgress++
		} else {
			cp.ConsecutiveNoProgress = 0
			cp.LastResultHash = digest
		}
		if wv, ok := asUint64(result["world_version"]); ok {
			cp.LastWorldVersion = wv
		}
		cp.Scratchpad = appendScratch(cp.Scratchpad, "tool "+compiled.Tool+" result: "+compactResult(result, 2000), r.maxScratch())
		r.record(TrajectoryEntry{Event: "tool_result", Step: cp.Steps, Tool: compiled.Tool, Arguments: compiled.Args,
			Digest: digest, WorldVersion: cp.LastWorldVersion})
		if cp.ConsecutiveNoProgress >= r.cfg.Budget.MaxNoProgress {
			return r.suspend(cp, "no_progress.loop_detected")
		}
		if err := r.save(cp); err != nil {
			return cp, err
		}
	}
}

func (r *Runtime) parkAndWait(ctx context.Context, cp *Checkpoint) (bool, error) {
	ids := make([]string, 0, len(cp.PendingTickets))
	for _, t := range cp.PendingTickets {
		ids = append(ids, t.TicketID)
	}
	timeoutSec := r.cfg.WaitTimeout.Seconds()
	if timeoutSec <= 0 {
		timeoutSec = 25
	}
	if timeoutSec > 60 {
		timeoutSec = 60
	}
	res, err := r.cfg.Tools.Invoke(ctx, "wait_for_events", map[string]any{
		"tickets": ids, "timeout_seconds": timeoutSec,
	})
	if err != nil {
		r.record(TrajectoryEntry{Event: "wake_error", Step: cp.Steps, Error: err.Error()})
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("ai: wait_for_events: %w", err)
	}
	res = normalizeResult(res)
	woke, _ := res["woke"].(bool)
	if !woke {
		r.record(TrajectoryEntry{Event: "park_timeout", Step: cp.Steps, Wakeup: strAny(res["reason"])})
		return false, nil
	}
	settledIDs := map[string]bool{}
	if raw, ok := res["settled_tickets"].([]any); ok {
		for _, item := range raw {
			m, _ := item.(map[string]any)
			if m == nil {
				continue
			}
			ts := ticketStateFromMap(m)
			if ts.TicketID == "" {
				continue
			}
			cp.Tickets[ts.TicketID] = ts
			if isTerminalStatus(ts.Status) {
				settledIDs[ts.TicketID] = true
				cp.Constraints = ApplyTicketFeedback(cp.Constraints, m)
			}
		}
	}
	cp.PendingTickets = removePending(cp.PendingTickets, settledIDs)
	if events, ok := res["events"].([]any); ok {
		for _, raw := range events {
			if ev, ok := raw.(map[string]any); ok {
				if strAny(ev["topic"]) == "lease.preempted" {
					cp.Constraints = addConstraint(cp.Constraints, "yield_to_human:human_preempted_agent")
				}
			}
		}
	}
	cp.Scratchpad = appendScratch(cp.Scratchpad, "wakeup: "+compactResult(res, 2500), r.maxScratch())
	cp.Status = StatusReady
	cp.ConsecutiveNoProgress = 0
	digest := sha256Hex([]byte(compactResult(res, 0)))
	r.record(TrajectoryEntry{Event: "wake", Step: cp.Steps, Wakeup: strAny(res["reason"]),
		Digest: digest, Status: "READY"})
	return true, nil
}

func asUint64(v any) (uint64, bool) {
	switch n := v.(type) {
	case float64:
		if n >= 0 {
			return uint64(n), true
		}
	case int:
		if n >= 0 {
			return uint64(n), true
		}
	case uint64:
		return n, true
	case int64:
		if n >= 0 {
			return uint64(n), true
		}
	case json.Number:
		i, err := n.Int64()
		if err == nil && i >= 0 {
			return uint64(i), true
		}
	}
	return 0, false
}
