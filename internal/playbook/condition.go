package playbook

import (
	"fmt"
	"strconv"
	"strings"
)

// Deterministic condition expressions used by kind=condition nodes. The
// grammar is intentionally tiny and side-effect free:
//
//	expr       := or
//	or         := and ( "||" and )*
//	and        := unary ( "&&" unary )*
//	unary      := "!" unary | primary
//	primary    := "(" expr ")" | comparison
//	comparison := atom [ ("=="|"!="|"<"|"<="|">"|">=") atom ]
//	atom       := string | number | true | false | variable | bareword
//	variable   := steps.NODE.state | steps.NODE.status | steps.NODE.task_id
//	            | params.NAME
//
// Bare words (e.g. COMMITTED, submitted) are string literals. There is no
// arithmetic, function call, property traversal, or host access. Runtime
// params are values supplied by the caller, never re-parsed as expressions.

const maxConditionLength = 512

type condExpr interface {
	evalCondition(env conditionEvalEnv) (any, error)
}

type conditionEvalEnv struct {
	Params    map[string]any
	NodeState map[string]NodeResult
}

type condLiteral struct{ value any }

func (l condLiteral) evalCondition(conditionEvalEnv) (any, error) { return l.value, nil }

type condVar struct {
	namespace string // params | steps
	name      string // params.NAME name or steps NODE
	field     string // steps field: state | status | task_id
}

func (v condVar) evalCondition(env conditionEvalEnv) (any, error) {
	if v.namespace == "params" {
		val, ok := env.Params[v.name]
		if !ok {
			return nil, nil
		}
		return val, nil
	}
	nr, ok := env.NodeState[v.name]
	if !ok {
		return nil, fmt.Errorf("upstream node %q has no result", v.name)
	}
	switch v.field {
	case "task_id":
		return nr.TaskID, nil
	case "status":
		return nr.Status, nil
	case "state":
		if nr.State != "" {
			return nr.State, nil
		}
		if nr.Status != "" {
			return nr.Status, nil
		}
		return "", nil
	}
	return nil, fmt.Errorf("unsupported step field %q", v.field)
}

type condUnary struct {
	op string
	x  condExpr
}

func (u condUnary) evalCondition(env conditionEvalEnv) (any, error) {
	v, err := u.x.evalCondition(env)
	if err != nil {
		return nil, err
	}
	if u.op == "!" {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("operator ! expects bool")
		}
		return !b, nil
	}
	return nil, fmt.Errorf("unsupported unary operator %q", u.op)
}

type condBinary struct {
	op          string
	left, right condExpr
}

func (b condBinary) evalCondition(env conditionEvalEnv) (any, error) {
	if b.op == "&&" || b.op == "||" {
		lv, err := b.left.evalCondition(env)
		if err != nil {
			return nil, err
		}
		lb, ok := lv.(bool)
		if !ok {
			return nil, fmt.Errorf("operator %s expects bool operands", b.op)
		}
		if b.op == "&&" && !lb {
			return false, nil
		}
		if b.op == "||" && lb {
			return true, nil
		}
		rv, err := b.right.evalCondition(env)
		if err != nil {
			return nil, err
		}
		rb, ok := rv.(bool)
		if !ok {
			return nil, fmt.Errorf("operator %s expects bool operands", b.op)
		}
		return rb, nil
	}
	lv, err := b.left.evalCondition(env)
	if err != nil {
		return nil, err
	}
	rv, err := b.right.evalCondition(env)
	if err != nil {
		return nil, err
	}
	switch b.op {
	case "==":
		return condEqual(lv, rv), nil
	case "!=":
		return !condEqual(lv, rv), nil
	case "<", "<=", ">", ">=":
		return condOrder(b.op, lv, rv)
	}
	return nil, fmt.Errorf("unsupported comparison operator %q", b.op)
}

func condEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if af, ok := condNumeric(a); ok {
		if bf, ok := condNumeric(b); ok {
			return af == bf
		}
		return false
	}
	switch av := a.(type) {
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	}
	// Arrays/objects are compared by compact JSON encoding so map order does
	// not leak; this remains deterministic and read-only.
	aj, aerr := jsonCompact(a)
	bj, berr := jsonCompact(b)
	return aerr == nil && berr == nil && aj == bj
}

func condNumeric(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

func condOrder(op string, a, b any) (bool, error) {
	if af, ok := condNumeric(a); ok {
		if bf, ok := condNumeric(b); ok {
			switch op {
			case "<":
				return af < bf, nil
			case "<=":
				return af <= bf, nil
			case ">":
				return af > bf, nil
			case ">=":
				return af >= bf, nil
			}
		}
		return false, fmt.Errorf("cannot order number and %T with %q", b, op)
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		switch op {
		case "<":
			return as < bs, nil
		case "<=":
			return as <= bs, nil
		case ">":
			return as > bs, nil
		case ">=":
			return as >= bs, nil
		}
	}
	return false, fmt.Errorf("cannot apply %q to %T and %T", op, a, b)
}

func jsonCompact(v any) (string, error) {
	// Local helper kept separate so condition.go has no encoding/json import
	// at package top for readability; uses the stdlib via condition_json.go.
	return compactJSON(v)
}

// --- lexer / parser ---------------------------------------------------------

type condTokenKind int

const (
	condTokEOF condTokenKind = iota
	condTokString
	condTokNumber
	condTokIdent
	condTokOp
	condTokLParen
	condTokRParen
)

type condToken struct {
	kind condTokenKind
	text string
	num  float64
}

type condLexer struct {
	input  string
	pos    int
	tokens []condToken
}

func lexCondition(input string) ([]condToken, error) {
	l := &condLexer{input: input}
	for {
		l.skipSpace()
		if l.pos >= len(l.input) {
			l.tokens = append(l.tokens, condToken{kind: condTokEOF})
			return l.tokens, nil
		}
		if len(l.tokens) > 256 {
			return nil, fmt.Errorf("condition expression has too many tokens")
		}
		ch := l.input[l.pos]
		switch {
		case ch == '(':
			l.tokens = append(l.tokens, condToken{kind: condTokLParen, text: "("})
			l.pos++
		case ch == ')':
			l.tokens = append(l.tokens, condToken{kind: condTokRParen, text: ")"})
			l.pos++
		case ch == '"' || ch == '\'':
			s, err := l.lexString(ch)
			if err != nil {
				return nil, err
			}
			l.tokens = append(l.tokens, condToken{kind: condTokString, text: s})
		case ch == '-' || (ch >= '0' && ch <= '9'):
			num, err := l.lexNumber()
			if err != nil {
				return nil, err
			}
			l.tokens = append(l.tokens, condToken{kind: condTokNumber, num: num})
		case isConditionIdentStart(ch):
			ident := l.lexIdent()
			l.tokens = append(l.tokens, condToken{kind: condTokIdent, text: ident})
		default:
			op, n, err := l.lexOperator()
			if err != nil {
				return nil, err
			}
			l.tokens = append(l.tokens, condToken{kind: condTokOp, text: op})
			l.pos += n
		}
	}
}

func (l *condLexer) skipSpace() {
	for l.pos < len(l.input) {
		switch l.input[l.pos] {
		case ' ', '\t', '\r', '\n':
			l.pos++
		default:
			return
		}
	}
}

func (l *condLexer) lexString(quote byte) (string, error) {
	l.pos++ // opening quote
	var b strings.Builder
	for l.pos < len(l.input) {
		ch := l.input[l.pos]
		l.pos++
		if ch == quote {
			return b.String(), nil
		}
		if ch != '\\' {
			b.WriteByte(ch)
			continue
		}
		if l.pos >= len(l.input) {
			return "", fmt.Errorf("unterminated escape in string literal")
		}
		esc := l.input[l.pos]
		l.pos++
		switch esc {
		case '\\', '"', '\'':
			b.WriteByte(esc)
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		default:
			return "", fmt.Errorf("unsupported string escape \\%c", esc)
		}
	}
	return "", fmt.Errorf("unterminated string literal")
}

func (l *condLexer) lexNumber() (float64, error) {
	start := l.pos
	if l.input[l.pos] == '-' {
		l.pos++
		if l.pos >= len(l.input) || l.input[l.pos] < '0' || l.input[l.pos] > '9' {
			return 0, fmt.Errorf("'-' must be followed by a number")
		}
	}
	for l.pos < len(l.input) && l.input[l.pos] >= '0' && l.input[l.pos] <= '9' {
		l.pos++
	}
	if l.pos < len(l.input) && l.input[l.pos] == '.' {
		l.pos++
		digits := 0
		for l.pos < len(l.input) && l.input[l.pos] >= '0' && l.input[l.pos] <= '9' {
			l.pos++
			digits++
		}
		if digits == 0 {
			return 0, fmt.Errorf("invalid number literal")
		}
	}
	if l.pos < len(l.input) && isConditionIdentStart(l.input[l.pos]) {
		return 0, fmt.Errorf("invalid number literal")
	}
	raw := l.input[start:l.pos]
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid number literal %q", raw)
	}
	return n, nil
}

func (l *condLexer) lexIdent() string {
	start := l.pos
	for l.pos < len(l.input) {
		ch := l.input[l.pos]
		if isConditionIdentStart(ch) || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' {
			l.pos++
			continue
		}
		break
	}
	return l.input[start:l.pos]
}

func (l *condLexer) lexOperator() (string, int, error) {
	rest := l.input[l.pos:]
	for _, op := range []string{"&&", "||", "==", "!=", "<=", ">="} {
		if strings.HasPrefix(rest, op) {
			return op, len(op), nil
		}
	}
	if len(rest) > 0 {
		switch rest[0] {
		case '<', '>', '!':
			return rest[:1], 1, nil
		}
	}
	return "", 0, fmt.Errorf("unexpected character %q in condition expression", string(rest[0]))
}

func isConditionIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

type condParser struct {
	tokens []condToken
	pos    int
	depth  int
}

func parseConditionExpression(expr string) (condExpr, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, fmt.Errorf("condition expression is empty")
	}
	if len(expr) > maxConditionLength {
		return nil, fmt.Errorf("condition expression exceeds %d characters", maxConditionLength)
	}
	tokens, err := lexCondition(expr)
	if err != nil {
		return nil, err
	}
	p := &condParser{tokens: tokens}
	parsed, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != condTokEOF {
		return nil, fmt.Errorf("unexpected trailing token %q", p.peek().text)
	}
	return parsed, nil
}

func (p *condParser) peek() condToken { return p.tokens[p.pos] }
func (p *condParser) next() condToken {
	t := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

func (p *condParser) enter() error {
	p.depth++
	if p.depth > 32 {
		return fmt.Errorf("condition expression nesting is too deep")
	}
	return nil
}
func (p *condParser) leave() { p.depth-- }

func (p *condParser) parseOr() (condExpr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == condTokOp && p.peek().text == "||" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = condBinary{op: "||", left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseAnd() (condExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == condTokOp && p.peek().text == "&&" {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = condBinary{op: "&&", left: left, right: right}
	}
	return left, nil
}

func (p *condParser) parseUnary() (condExpr, error) {
	if p.peek().kind == condTokOp && p.peek().text == "!" {
		p.next()
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return condUnary{op: "!", x: x}, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condExpr, error) {
	if p.peek().kind == condTokLParen {
		p.next()
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek().kind != condTokRParen {
			return nil, fmt.Errorf("missing closing ')'")
		}
		p.next()
		// Allow parenthesized expression as a comparison operand: (a) == b.
		if p.peek().kind == condTokOp && isCondCompareOp(p.peek().text) {
			op := p.next().text
			right, err := p.parseAtom()
			if err != nil {
				return nil, err
			}
			return condBinary{op: op, left: expr, right: right}, nil
		}
		return expr, nil
	}
	return p.parseComparison()
}

func (p *condParser) parseComparison() (condExpr, error) {
	left, err := p.parseAtom()
	if err != nil {
		return nil, err
	}
	if p.peek().kind == condTokOp && isCondCompareOp(p.peek().text) {
		op := p.next().text
		right, err := p.parseAtom()
		if err != nil {
			return nil, err
		}
		if p.peek().kind == condTokOp && isCondCompareOp(p.peek().text) {
			return nil, fmt.Errorf("chained comparison operators require parentheses")
		}
		return condBinary{op: op, left: left, right: right}, nil
	}
	return left, nil
}

func isCondCompareOp(op string) bool {
	switch op {
	case "==", "!=", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func (p *condParser) parseAtom() (condExpr, error) {
	tok := p.next()
	switch tok.kind {
	case condTokString:
		return condLiteral{value: tok.text}, nil
	case condTokNumber:
		return condLiteral{value: tok.num}, nil
	case condTokIdent:
		switch tok.text {
		case "true":
			return condLiteral{value: true}, nil
		case "false":
			return condLiteral{value: false}, nil
		case "null", "nil":
			return condLiteral{value: nil}, nil
		}
		if strings.Contains(tok.text, ".") {
			parts := strings.Split(tok.text, ".")
			switch parts[0] {
			case "params":
				if len(parts) != 2 || !templateIdentRE.MatchString(parts[1]) {
					return nil, fmt.Errorf("invalid params reference %q", tok.text)
				}
				return condVar{namespace: "params", name: parts[1]}, nil
			case "steps":
				if len(parts) != 3 || !templateIdentRE.MatchString(parts[1]) {
					return nil, fmt.Errorf("invalid steps reference %q", tok.text)
				}
				switch parts[2] {
				case "state", "status", "task_id":
				default:
					return nil, fmt.Errorf("unsupported step field %q (allowed: state, status, task_id)", tok.text)
				}
				return condVar{namespace: "steps", name: parts[1], field: parts[2]}, nil
			default:
				return nil, fmt.Errorf("unsupported variable namespace %q", tok.text)
			}
		}
		if !templateIdentRE.MatchString(tok.text) {
			return nil, fmt.Errorf("invalid identifier %q", tok.text)
		}
		// Bare enum-like identifiers are string literals (e.g. COMMITTED).
		return condLiteral{value: tok.text}, nil
	default:
		return nil, fmt.Errorf("expected condition value, got %q", tok.text)
	}
}

func validateConditionRefs(expr condExpr, selfNode string, pb Playbook) error {
	switch e := expr.(type) {
	case condVar:
		if e.namespace == "steps" {
			nodeExists := false
			for _, n := range pb.Nodes {
				if n.ID == e.name {
					nodeExists = true
					break
				}
			}
			if !nodeExists {
				return fmt.Errorf("unknown node %q", e.name)
			}
			if e.name == selfNode {
				return fmt.Errorf("cannot reference own node")
			}
			if !reachableUpstream(pb, e.name, selfNode) {
				return fmt.Errorf("node %q is not an upstream dependency", e.name)
			}
		}
	case condUnary:
		return validateConditionRefs(e.x, selfNode, pb)
	case condBinary:
		if err := validateConditionRefs(e.left, selfNode, pb); err != nil {
			return err
		}
		return validateConditionRefs(e.right, selfNode, pb)
	}
	return nil
}

func validateConditionExpression(expr, selfNode string, pb Playbook) error {
	parsed, err := parseConditionExpression(expr)
	if err != nil {
		return err
	}
	return validateConditionRefs(parsed, selfNode, pb)
}

func evalConditionExpression(expr string, env conditionEvalEnv) (bool, error) {
	parsed, err := parseConditionExpression(expr)
	if err != nil {
		return false, err
	}
	val, err := parsed.evalCondition(env)
	if err != nil {
		return false, err
	}
	b, ok := val.(bool)
	if !ok {
		return false, fmt.Errorf("condition must evaluate to bool, got %T", val)
	}
	return b, nil
}
