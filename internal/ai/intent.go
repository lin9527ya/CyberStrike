package ai

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/mcp"
	"github.com/cyberstrike/cyberstrike/internal/redact"
	"github.com/cyberstrike/cyberstrike/internal/roles"
)

// ModelDecision is the strict output contract requested from the LLM.
type ModelDecision struct {
	Hypothesis      string         `json:"hypothesis"`
	Action          string         `json:"action"`
	Tool            string         `json:"tool,omitempty"`
	Arguments       map[string]any `json:"arguments,omitempty"`
	Reason          string         `json:"reason,omitempty"`
	ExpectedBenefit string         `json:"expected_benefit,omitempty"`
	Evidence        []string       `json:"evidence,omitempty"`
}

// CompiledIntent is a locally preflighted tool call. Compilation never touches
// Teamserver, so syntax/precondition mistakes do not pollute the audit ledger.
type CompiledIntent struct {
	Tool  string         `json:"tool"`
	Args  map[string]any `json:"args"`
	Input string         `json:"input_hash"`
}

type Compiler struct {
	Role            roles.Role
	ForbiddenTokens []string
}

var ErrPreflight = errors.New("E_PREFLIGHT_REJECTED")

// Compile validates a model decision against the role-filtered tool schemas
// and local deny conditions before any MCP/control-plane call is made.
func (c *Compiler) Compile(decision ModelDecision, tools []mcp.Tool) (*CompiledIntent, error) {
	if strings.TrimSpace(decision.Tool) == "" {
		return nil, fmt.Errorf("%w: missing tool name", ErrPreflight)
	}
	var tool *mcp.Tool
	for i := range tools {
		if tools[i].Name == decision.Tool {
			tool = &tools[i]
			break
		}
	}
	if tool == nil {
		return nil, fmt.Errorf("%w: tool %q is not available to role %s", ErrPreflight, decision.Tool, c.Role)
	}
	args := decision.Arguments
	if args == nil {
		args = map[string]any{}
	}
	if _, ok := args["force"]; ok {
		return nil, fmt.Errorf("%w: force is never permitted for AI intents", ErrPreflight)
	}
	rawSchema, err := json.Marshal(tool.InputSchema)
	if err != nil {
		return nil, fmt.Errorf("%w: schema encode: %v", ErrPreflight, err)
	}
	rawArgs, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("%w: args encode: %v", ErrPreflight, err)
	}
	if err := redact.ValidateJSONSchema(rawSchema, rawArgs); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPreflight, err)
	}
	// Local forbidden-token check (e.g. human do-not-touch hints / disabled
	// identifiers) is a best-effort prefilter; Teamserver remains authoritative.
	for _, forbidden := range c.ForbiddenTokens {
		forbidden = strings.TrimSpace(forbidden)
		if forbidden == "" {
			continue
		}
		if strings.Contains(string(rawArgs), forbidden) {
			return nil, fmt.Errorf("%w: forbidden target/reference %q", ErrPreflight, forbidden)
		}
	}
	// Reject non-JSON-safe values explicitly (numbers must be finite etc).
	if _, err := json.Marshal(args); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPreflight, err)
	}
	return &CompiledIntent{Tool: tool.Name, Args: args, Input: hashIntent(tool.Name, args)}, nil
}

func hashIntent(tool string, args map[string]any) string {
	raw, _ := json.Marshal(map[string]any{"tool": tool, "args": args})
	return sha256Hex(raw)
}

// ApprovalCard is the structured HITL package created when a ticket enters
// PENDING_APPROVAL. It is stored in checkpoints/trajectory, never sent as
// unstructured prose.
type ApprovalCard struct {
	ApprovalID       string   `json:"approval_card_id"`
	TaskID           string   `json:"task_id"`
	AgentID          string   `json:"agent_id"`
	Role             string   `json:"role"`
	CapabilityID     string   `json:"capability_id"`
	SessionRef       string   `json:"session_ref,omitempty"`
	Hypothesis       string   `json:"hypothesis,omitempty"`
	ExpectedBenefit  string   `json:"expected_benefit,omitempty"`
	RiskAssessment   string   `json:"risk_assessment,omitempty"`
	MatchedRule      string   `json:"matched_rule,omitempty"`
	EnvelopeCovered  bool     `json:"envelope_covered"`
	CleanupRecipe    string   `json:"cleanup_recipe_id,omitempty"`
	Evidence         []string `json:"evidence,omitempty"`
	ArgumentsSummary string   `json:"arguments_summary,omitempty"`
	CreatedAt        string   `json:"created_at"`
}

func BuildApprovalCard(agentID string, role roles.Role, decision ModelDecision, ticket map[string]any, now time.Time) ApprovalCard {
	card := ApprovalCard{
		TaskID: strAny(ticket["ticket_id"]), AgentID: agentID, Role: string(role),
		CapabilityID: strAny(ticket["capability_id"]), SessionRef: strAny(ticket["session_ref"]),
		Hypothesis: decision.Hypothesis, ExpectedBenefit: decision.ExpectedBenefit,
		RiskAssessment: decision.Reason, Evidence: append([]string(nil), decision.Evidence...),
		CreatedAt: now.UTC().Format(time.RFC3339), ArgumentsSummary: summarizeArgs(decision.Arguments),
	}
	if gov, ok := ticket["governance"].(map[string]any); ok {
		card.ApprovalID = strAny(gov["approval_card_id"])
		card.MatchedRule = strAny(gov["matched_rule"])
		card.EnvelopeCovered, _ = gov["envelope_covered"].(bool)
		if reason := strAny(gov["policy_reason"]); card.RiskAssessment == "" {
			card.RiskAssessment = reason
		}
	}
	if card.RiskAssessment == "" {
		card.RiskAssessment = "policy/HITL review required"
	}
	sort.Strings(card.Evidence)
	return card
}

func strAny(v any) string {
	s, _ := v.(string)
	return s
}

func summarizeArgs(args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b := strings.Builder{}
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		raw, _ := json.Marshal(args[k])
		s := string(raw)
		if len(s) > 80 {
			s = s[:80] + "..."
		}
		b.WriteString(k + ":" + s)
	}
	b.WriteString("}")
	return b.String()
}
