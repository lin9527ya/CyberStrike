package playbook

import (
	"strings"
	"testing"
)

func TestConditionExpressionEvaluation(t *testing.T) {
	env := conditionEvalEnv{
		Params: map[string]any{
			"mode": "full", "count": float64(5), "small": int(2), "neg": float64(-2),
			"flag": true, "skip": false, "msg": "hello world", "multiline": "a\nb",
			"tags": []any{"a", "b"},
		},
		NodeState: map[string]NodeResult{
			"whoami": {NodeID: "whoami", Status: "submitted", State: "TASK_STATE_COMMITTED", TaskID: "t-1"},
			"cond":   {NodeID: "cond", Status: "completed", State: "true"},
			"dead":   {NodeID: "dead", Status: "failed", Error: "boom"},
			"skip":   {NodeID: "skip", Status: "skipped", Error: "no matching branch"},
		},
	}
	cases := []struct {
		expr string
		want bool
	}{
		{`params.mode == "full"`, true},
		{`params.mode == full`, true},
		{`params.mode != 'quick'`, true},
		{`params.count >= 5 && params.count < 10`, true},
		{`params.small >= 2`, true},
		{`params.small == 2.0`, true},
		{`params.neg == -2`, true},
		{`params.flag && !params.skip`, true},
		{`!(params.mode == "quick") || params.skip`, true},
		{`steps.whoami.state == TASK_STATE_COMMITTED`, true},
		{`steps.whoami.task_id == "t-1"`, true},
		{`steps.whoami.status == submitted`, true},
		{`steps.dead.status == failed && steps.dead.state == "failed"`, true},
		{`steps.skip.status == skipped`, true},
		{`steps.cond.status == completed && steps.cond.state == "true"`, true},
		{`params.mode > "a"`, true},
		{`params.msg == "hello world"`, true},
		{`params.multiline == "a\nb"`, true},
		{`params.missing == null`, true},
		{`params.tags == params.tags`, true},
		{`params.mode == "x" || params.flag && params.missing == null`, true},
		{`true || steps.missing.state == "x"`, true},
		{`false && steps.missing.state == "x"`, false},
		{`(params.count == 5) && params.flag`, true},
		{`params.mode == "quick"`, false},
		{`steps.whoami.state == TASK_STATE_FAILED`, false},
		{`params.count == 6`, false},
	}
	for _, tc := range cases {
		got, err := evalConditionExpression(tc.expr, env)
		if err != nil {
			t.Errorf("eval %q: unexpected error %v", tc.expr, err)
			continue
		}
		if got != tc.want {
			t.Errorf("eval %q = %v, want %v", tc.expr, got, tc.want)
		}
	}

	errorsByExpr := []struct {
		expr string
		sub  string
	}{
		{``, "empty"},
		{`params.x ==`, "expected condition value"},
		{`params.x == 1 == 2`, "chained comparison"},
		{`foo(1)`, "trailing token"},
		{`1 + 2 == 3`, "unexpected character"},
		{`params.x... == 1`, "invalid params reference"},
		{`env.HOME == "x"`, "unsupported variable namespace"},
		{`steps.whoami.exit_code == 1`, "unsupported step field"},
		{`steps.missing.state == "x"`, "has no result"},
		{`params.mode`, "must evaluate to bool"},
		{`params.flag && params.mode`, "expects bool"},
		{`params.mode < 3`, "cannot apply"},
		{`params.flag &&`, "expected condition value"},
		{`params.msg == "unterminated`, "unterminated string"},
		{`params.msg == "bad\q"`, "unsupported string escape"},
		{`- == 1`, "'-' must be followed by a number"},
		{`@`, "unexpected character"},
		{strings.Repeat("(", 40) + `params.flag` + strings.Repeat(")", 40), "nesting is too deep"},
		{`params.flag` + strings.Repeat(" ", 600) + `== true`, "exceeds"},
	}
	for _, tc := range errorsByExpr {
		_, err := evalConditionExpression(tc.expr, env)
		if err == nil {
			t.Errorf("eval %q succeeded, want error containing %q", tc.expr, tc.sub)
			continue
		}
		if !strings.Contains(err.Error(), tc.sub) {
			t.Errorf("eval %q error = %v, want substring %q", tc.expr, err, tc.sub)
		}
	}
}
