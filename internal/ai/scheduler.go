package ai

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

// Budget hard-caps an agent. Zero means unlimited for that dimension.
type Budget struct {
	MaxSteps      int
	MaxTokens     int
	MaxCostMicros int64
	MaxNoProgress int
}

// Exceeded returns a deterministic suspend reason when the budget is hit.
func (b Budget) Exceeded(steps, tokens int, costMicros int64) (string, bool) {
	if b.MaxSteps > 0 && steps >= b.MaxSteps {
		return "budget.steps_exhausted", true
	}
	if b.MaxTokens > 0 && tokens >= b.MaxTokens {
		return "budget.tokens_exhausted", true
	}
	if b.MaxCostMicros > 0 && costMicros >= b.MaxCostMicros {
		return "budget.cost_exhausted", true
	}
	return "", false
}

// ScoreCandidate implements the exploration scheduler's deterministic
// priority trade-off between information gain, strategic value, OPSEC risk and
// step cost. Higher is better.
func ScoreCandidate(infoGain, strategicValue, opsecRisk, stepCost float64) float64 {
	return 1.0*infoGain + 0.8*strategicValue - 1.5*opsecRisk - 1.2*stepCost
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func actionHash(tool string, args map[string]any) string {
	raw := compactResult(map[string]any{"tool": tool, "arguments": args}, 0)
	return sha256Hex([]byte(raw))
}

func addConstraint(constraints []string, c string) []string {
	c = strings.TrimSpace(c)
	if c == "" {
		return constraints
	}
	for _, existing := range constraints {
		if existing == c {
			return constraints
		}
	}
	constraints = append(constraints, c)
	if len(constraints) > 24 {
		constraints = constraints[len(constraints)-24:]
	}
	return constraints
}

// ApplyTicketFeedback converts deterministic task results into durable
// constraints for the next planning step (policy alternatives, human rejection
// guidance, EDR blocked feedback).
func ApplyTicketFeedback(constraints []string, ticket map[string]any) []string {
	status := strings.TrimPrefix(strAny(ticket["status"]), "TASK_STATE_")
	errCode := strings.TrimPrefix(strAny(ticket["error_code"]), "SEMANTIC_ERROR_CODE_")
	detail := strings.TrimSpace(strAny(ticket["error_detail"]))
	gov, _ := ticket["governance"].(map[string]any)
	switch status {
	case "REJECTED_POLICY":
		rule := ""
		reason := detail
		if gov != nil {
			rule = strAny(gov["matched_rule"])
			if r := strAny(gov["policy_reason"]); r != "" {
				reason = r
			}
			if alts, ok := gov["suggested_alternatives"].([]any); ok {
				for _, raw := range alts {
					if m, ok := raw.(map[string]any); ok {
						capID := strAny(m["capability_id"])
						if capID != "" {
							constraints = addConstraint(constraints, "prefer_alternative:"+capID)
						}
					}
				}
			}
		}
		constraints = addConstraint(constraints, "policy_rejection:"+rule+":"+reason)
	case "REJECTED_HUMAN":
		constraints = addConstraint(constraints, "human_rejection:"+detail)
	case "INVALIDATED_STALE":
		constraints = addConstraint(constraints, "stale_precondition:"+detail)
	case "CANCELLED_PREEMPTED":
		constraints = addConstraint(constraints, "yield_to_human:human_preempted_agent")
	}
	if errCode == "EDR_BLOCKED" {
		constraints = addConstraint(constraints, "edr_blocked:"+strAny(ticket["session_ref"]))
	}
	return constraints
}

// SortedConstraints returns a stable copy for prompt background serialization.
func SortedConstraints(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
