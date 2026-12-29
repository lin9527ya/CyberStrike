package buildfactory

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The build factory ships a deliberately small, deterministic YARA subset so
// private detection rules can run inside static preflight without external
// binaries or network access. Supported syntax:
//
//	rule NAME {
//	  strings:
//	    $a = "text" [nocase] [wide] [ascii]
//	    $b = { 4D 5A ?? ?? }
//	  condition:
//	    any of them | all of them | N of them | any of ($a*) |
//	    $a and not $b | ( ... )
//	}

type yaraPattern struct {
	id      string
	text    []byte
	hexVal  []byte
	hexMask []byte
	hex     bool
	nocase  bool
	wide    bool
	ascii   bool
}

type yaraSelector struct {
	id       string
	wildcard bool
}

type yaraExpr struct {
	kind    string // true|false|str|and|or|not|quant
	id      string
	quant   string // any|all|number
	count   int
	them    bool
	selects []yaraSelector
	kids    []*yaraExpr
}

type compiledYaraRule struct {
	name     string
	severity string
	patterns []yaraPattern
	cond     *yaraExpr
}

// YaraMatch is one rule hit with bounded evidence.
type YaraMatch struct {
	Rule     string           `json:"rule"`
	Severity string           `json:"severity"`
	Strings  []map[string]any `json:"matched_strings,omitempty"`
}

var yaraHeaderRE = regexp.MustCompile(`\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{`)
var yaraStringLineRE = regexp.MustCompile(`^\s*(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$`)
var yaraHexByteRE = regexp.MustCompile(`^[0-9A-Fa-f?]{2}$`)

// CompileYaraRules parses and validates every configured private rule.
func CompileYaraRules(rules []YaraRule) ([]*compiledYaraRule, error) {
	out := make([]*compiledYaraRule, 0, len(rules))
	for i, wrapper := range rules {
		src := strings.TrimSpace(wrapper.Source)
		if src == "" {
			return nil, fmt.Errorf("yara rule %d: empty source", i+1)
		}
		severity := strings.ToLower(strings.TrimSpace(wrapper.Severity))
		if severity == "" {
			severity = "fail"
		}
		if severity != "fail" && severity != "warn" {
			return nil, fmt.Errorf("yara rule %q: severity must be fail|warn", wrapper.Name)
		}
		parsed, err := parseYaraSource(src, severity)
		if err != nil {
			return nil, err
		}
		if len(parsed) == 0 {
			return nil, errors.New("yara source contains no rule block")
		}
		if name := strings.TrimSpace(wrapper.Name); name != "" && len(parsed) == 1 && parsed[0].name != name {
			// Keep the source rule name; the optional Name field is metadata.
			parsed[0].name = name
		}
		out = append(out, parsed...)
	}
	return out, nil
}

func parseYaraSource(src, severity string) ([]*compiledYaraRule, error) {
	var out []*compiledYaraRule
	pos := 0
	for {
		loc := yaraHeaderRE.FindStringSubmatchIndex(src[pos:])
		if loc == nil {
			break
		}
		name := src[pos+loc[2] : pos+loc[3]]
		open := pos + loc[1] - 1 // '{'
		end, err := findMatchingBrace(src, open)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		body := src[open+1 : end]
		rule, err := parseYaraBody(name, body, severity)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", name, err)
		}
		out = append(out, rule)
		pos = end + 1
	}
	if len(out) == 0 && strings.TrimSpace(src) != "" {
		return nil, errors.New("missing 'rule NAME {' header")
	}
	return out, nil
}

func findMatchingBrace(src string, open int) (int, error) {
	depth := 0
	inString := false
	escaped := false
	for i := open; i < len(src); i++ {
		ch := src[i]
		if inString {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, errors.New("unterminated rule block")
}

func parseYaraBody(name, body, severity string) (*compiledYaraRule, error) {
	rule := &compiledYaraRule{name: name, severity: severity}
	strIdx := regexp.MustCompile(`\bstrings\s*:`).FindStringIndex(body)
	condIdx := regexp.MustCompile(`\bcondition\s*:`).FindStringIndex(body)
	if condIdx == nil {
		return nil, errors.New("missing condition: section")
	}
	if strIdx != nil {
		if strIdx[0] > condIdx[0] {
			return nil, errors.New("strings: section must precede condition:")
		}
		stringsBody := body[strIdx[1]:condIdx[0]]
		seen := map[string]bool{}
		for _, line := range strings.Split(stringsBody, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "/*") || strings.HasPrefix(line, "*") {
				continue
			}
			m := yaraStringLineRE.FindStringSubmatch(line)
			if m == nil {
				return nil, fmt.Errorf("invalid string definition %q", line)
			}
			id := m[1]
			if seen[id] {
				return nil, fmt.Errorf("duplicate string identifier %s", id)
			}
			seen[id] = true
			pat, err := parseYaraPattern(id, strings.TrimSpace(m[2]))
			if err != nil {
				return nil, err
			}
			rule.patterns = append(rule.patterns, pat)
		}
	}
	condSrc := strings.TrimSpace(body[condIdx[1]:])
	expr, err := parseYaraCondition(condSrc)
	if err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	if err := validateYaraExpr(expr, rule.patterns); err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	rule.cond = expr
	return rule, nil
}

func parseYaraPattern(id, rhs string) (yaraPattern, error) {
	pat := yaraPattern{id: id, ascii: true}
	if strings.HasPrefix(rhs, `"`) {
		end := -1
		escaped := false
		for i := 1; i < len(rhs); i++ {
			if escaped {
				escaped = false
				continue
			}
			if rhs[i] == '\\' {
				escaped = true
				continue
			}
			if rhs[i] == '"' {
				end = i
				break
			}
		}
		if end < 0 {
			return pat, fmt.Errorf("string %s: unterminated literal", id)
		}
		unquoted, err := strconv.Unquote(rhs[:end+1])
		if err != nil {
			return pat, fmt.Errorf("string %s: %w", id, err)
		}
		if unquoted == "" {
			return pat, fmt.Errorf("string %s: empty literal", id)
		}
		pat.text = []byte(unquoted)
		mods := strings.Fields(strings.ToLower(strings.TrimSpace(rhs[end+1:])))
		explicitASCII := false
		explicitWide := false
		for _, mod := range mods {
			switch mod {
			case "nocase":
				pat.nocase = true
			case "wide":
				pat.wide = true
				explicitWide = true
			case "ascii":
				explicitASCII = true
			case "fullword":
				// Fullword is accepted but treated as a plain match in the
				// minimal engine; operators can add boundaries with hex rules.
			default:
				return pat, fmt.Errorf("string %s: unsupported modifier %q", id, mod)
			}
		}
		if explicitWide && !explicitASCII {
			pat.ascii = false
		}
		return pat, nil
	}
	if strings.HasPrefix(rhs, "{") {
		if !strings.HasSuffix(rhs, "}") {
			return pat, fmt.Errorf("string %s: unterminated hex pattern", id)
		}
		pat.hex = true
		pat.ascii = false
		inner := strings.TrimSpace(rhs[1 : len(rhs)-1])
		if inner == "" {
			return pat, fmt.Errorf("string %s: empty hex pattern", id)
		}
		for _, tok := range strings.Fields(inner) {
			if !yaraHexByteRE.MatchString(tok) {
				return pat, fmt.Errorf("string %s: unsupported hex token %q", id, tok)
			}
			var val, mask byte
			if tok[0] == '?' {
				mask &^= 0xF0
			} else {
				n, err := strconv.ParseUint(tok[:1], 16, 8)
				if err != nil {
					return pat, fmt.Errorf("string %s: invalid hex token %q", id, tok)
				}
				val |= byte(n) << 4
				mask |= 0xF0
			}
			if tok[1] == '?' {
				// low nibble wildcard
			} else {
				n, err := strconv.ParseUint(tok[1:2], 16, 8)
				if err != nil {
					return pat, fmt.Errorf("string %s: invalid hex token %q", id, tok)
				}
				val |= byte(n)
				mask |= 0x0F
			}
			pat.hexVal = append(pat.hexVal, val)
			pat.hexMask = append(pat.hexMask, mask)
		}
		return pat, nil
	}
	return pat, fmt.Errorf("string %s: expected quoted text or { hex }", id)
}

func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func (p yaraPattern) matchOffset(data []byte) int {
	if p.hex {
		n := len(p.hexVal)
		if n == 0 || len(data) < n {
			return -1
		}
		for i := 0; i <= len(data)-n; i++ {
			ok := true
			for j := 0; j < n; j++ {
				if data[i+j]&p.hexMask[j] != p.hexVal[j]&p.hexMask[j] {
					ok = false
					break
				}
			}
			if ok {
				return i
			}
		}
		return -1
	}
	needle := p.text
	hay := data
	var variants [][]byte
	if p.ascii {
		variants = append(variants, needle)
	}
	if p.wide {
		wide := make([]byte, 0, len(needle)*2)
		for _, c := range needle {
			wide = append(wide, c, 0)
		}
		variants = append(variants, wide)
	}
	best := -1
	for _, variant := range variants {
		needleV := variant
		hayV := hay
		if p.nocase {
			needleV = asciiLower(variant)
			hayV = asciiLower(data)
		}
		idx := bytes.Index(hayV, needleV)
		if idx >= 0 && (best < 0 || idx < best) {
			best = idx
		}
	}
	return best
}

// --- condition parser -------------------------------------------------------

type yaraTokenizer struct {
	toks []string
	pos  int
}

func tokenizeYaraCondition(src string) ([]string, error) {
	var toks []string
	for i := 0; i < len(src); {
		ch := src[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n':
			i++
		case ch == '(' || ch == ')' || ch == ',':
			toks = append(toks, string(ch))
			i++
		case ch == '$':
			j := i + 1
			for j < len(src) && (src[j] == '_' || src[j] == '*' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			if j == i+1 {
				return nil, fmt.Errorf("invalid string reference near %q", src[i:])
			}
			toks = append(toks, src[i:j])
			i = j
		case ch >= '0' && ch <= '9':
			j := i + 1
			for j < len(src) && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			toks = append(toks, src[i:j])
			i = j
		case ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '_':
			j := i + 1
			for j < len(src) && (src[j] == '_' || src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z' || src[j] >= '0' && src[j] <= '9') {
				j++
			}
			toks = append(toks, strings.ToLower(src[i:j]))
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q", string(ch))
		}
	}
	return toks, nil
}

func parseYaraCondition(src string) (*yaraExpr, error) {
	toks, err := tokenizeYaraCondition(src)
	if err != nil {
		return nil, err
	}
	p := &yaraConditionParser{toks: toks}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected token %q", p.toks[p.pos])
	}
	return expr, nil
}

type yaraConditionParser struct {
	toks []string
	pos  int
}

func (p *yaraConditionParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}
func (p *yaraConditionParser) next() string {
	t := p.peek()
	if t != "" {
		p.pos++
	}
	return t
}
func (p *yaraConditionParser) expect(tok string) error {
	if p.next() != tok {
		return fmt.Errorf("expected %q", tok)
	}
	return nil
}

func (p *yaraConditionParser) parseOr() (*yaraExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek() == "or" {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &yaraExpr{kind: "or", kids: []*yaraExpr{left, right}}
	}
	return left, nil
}

func (p *yaraConditionParser) parseAnd() (*yaraExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.peek() == "and" {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &yaraExpr{kind: "and", kids: []*yaraExpr{left, right}}
	}
	return left, nil
}

func (p *yaraConditionParser) parseNot() (*yaraExpr, error) {
	if p.peek() == "not" {
		p.next()
		child, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &yaraExpr{kind: "not", kids: []*yaraExpr{child}}, nil
	}
	return p.parsePrimary()
}

func (p *yaraConditionParser) parsePrimary() (*yaraExpr, error) {
	tok := p.peek()
	switch {
	case tok == "":
		return nil, errors.New("unexpected end of condition")
	case tok == "(":
		p.next()
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
		return inner, nil
	case tok == "true":
		p.next()
		return &yaraExpr{kind: "true"}, nil
	case tok == "false":
		p.next()
		return &yaraExpr{kind: "false"}, nil
	case strings.HasPrefix(tok, "$"):
		if strings.Contains(tok, "*") {
			return nil, fmt.Errorf("wildcard %s is only valid inside a set", tok)
		}
		p.next()
		return &yaraExpr{kind: "str", id: tok}, nil
	case tok == "any" || tok == "all" || (tok[0] >= '0' && tok[0] <= '9'):
		return p.parseQuantified()
	default:
		return nil, fmt.Errorf("unexpected token %q", tok)
	}
}

func (p *yaraConditionParser) parseQuantified() (*yaraExpr, error) {
	quantTok := p.next()
	expr := &yaraExpr{kind: "quant", quant: quantTok}
	if n, err := strconv.Atoi(quantTok); err == nil {
		if n <= 0 {
			return nil, errors.New("quantifier count must be positive")
		}
		expr.quant = "number"
		expr.count = n
	}
	if p.next() != "of" {
		return nil, errors.New("expected 'of' after quantifier")
	}
	if p.peek() == "them" {
		p.next()
		expr.them = true
		return expr, nil
	}
	if err := p.expect("("); err != nil {
		return nil, err
	}
	for {
		tok := p.next()
		if !strings.HasPrefix(tok, "$") {
			return nil, fmt.Errorf("expected string identifier in set, got %q", tok)
		}
		sel := yaraSelector{id: tok}
		if strings.HasSuffix(tok, "*") {
			sel.id = strings.TrimSuffix(tok, "*")
			sel.wildcard = true
		}
		expr.selects = append(expr.selects, sel)
		if p.peek() == "," {
			p.next()
			continue
		}
		break
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	return expr, nil
}

func validateYaraExpr(expr *yaraExpr, patterns []yaraPattern) error {
	if expr == nil {
		return errors.New("empty condition")
	}
	ids := map[string]bool{}
	for _, pat := range patterns {
		ids[pat.id] = true
	}
	var walk func(e *yaraExpr) error
	walk = func(e *yaraExpr) error {
		switch e.kind {
		case "str":
			if !ids[e.id] {
				return fmt.Errorf("reference to undefined string %s", e.id)
			}
		case "quant":
			if e.them {
				if len(patterns) == 0 {
					return errors.New("'them' used with no strings defined")
				}
				return nil
			}
			if len(e.selects) == 0 {
				return errors.New("empty string set")
			}
			for _, sel := range e.selects {
				if sel.wildcard {
					found := false
					for id := range ids {
						if strings.HasPrefix(id, sel.id) {
							found = true
							break
						}
					}
					if !found {
						return fmt.Errorf("wildcard %s* matches no strings", sel.id)
					}
				} else if !ids[sel.id] {
					return fmt.Errorf("reference to undefined string %s", sel.id)
				}
			}
		case "and", "or", "not":
			if len(e.kids) == 0 {
				return errors.New("missing operand")
			}
			for _, kid := range e.kids {
				if err := walk(kid); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(expr)
}

func evalYaraExpr(e *yaraExpr, matched map[string]bool, patterns []yaraPattern) bool {
	switch e.kind {
	case "true":
		return true
	case "false":
		return false
	case "str":
		return matched[e.id]
	case "not":
		return !evalYaraExpr(e.kids[0], matched, patterns)
	case "and":
		for _, kid := range e.kids {
			if !evalYaraExpr(kid, matched, patterns) {
				return false
			}
		}
		return true
	case "or":
		for _, kid := range e.kids {
			if evalYaraExpr(kid, matched, patterns) {
				return true
			}
		}
		return false
	case "quant":
		selected := []string{}
		if e.them {
			for _, pat := range patterns {
				selected = append(selected, pat.id)
			}
		} else {
			for _, sel := range e.selects {
				for _, pat := range patterns {
					if sel.wildcard && strings.HasPrefix(pat.id, sel.id) {
						selected = append(selected, pat.id)
					} else if !sel.wildcard && pat.id == sel.id {
						selected = append(selected, pat.id)
					}
				}
			}
		}
		hits := 0
		for _, id := range selected {
			if matched[id] {
				hits++
			}
		}
		switch e.quant {
		case "any":
			return hits > 0
		case "all":
			return len(selected) > 0 && hits == len(selected)
		default:
			return hits >= e.count
		}
	}
	return false
}

// EvalYaraRules returns all rules that match data.
func EvalYaraRules(rules []*compiledYaraRule, data []byte) []YaraMatch {
	out := []YaraMatch{}
	for _, rule := range rules {
		matched := map[string]bool{}
		evidence := []map[string]any{}
		for _, pat := range rule.patterns {
			off := pat.matchOffset(data)
			if off >= 0 {
				matched[pat.id] = true
				evidence = append(evidence, map[string]any{"id": pat.id, "offset": off})
			}
		}
		if evalYaraExpr(rule.cond, matched, rule.patterns) {
			out = append(out, YaraMatch{Rule: rule.name, Severity: rule.severity, Strings: evidence})
		}
	}
	return out
}
