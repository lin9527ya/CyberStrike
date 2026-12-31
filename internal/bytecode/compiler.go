package bytecode

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// CompileInfo summarizes a compiled module for CLI/Web lint and audit output.
type CompileInfo struct {
	Locals     int      `json:"locals"`
	Constants  int      `json:"constants"`
	CodeBytes  int      `json:"code_bytes"`
	MaxSteps   uint32   `json:"max_steps"`
	ParamsUsed []string `json:"params_used,omitempty"`
	SHA256     string   `json:"sha256,omitempty"`
}

// CompileOptions controls compilation limits.
type CompileOptions struct {
	MaxSteps uint32
}

// LintResult reports compile errors, advisories and static module info.
type LintResult struct {
	OK       bool        `json:"ok"`
	Errors   []string    `json:"errors,omitempty"`
	Warnings []string    `json:"warnings,omitempty"`
	Info     CompileInfo `json:"info"`
}

// ---- lexer ---------------------------------------------------------------

type tokKind int

const (
	tokEOF tokKind = iota
	tokIdent
	tokNumber
	tokString
	tokSym
)

type token struct {
	kind tokKind
	lit  string
	num  float64
	line int
	col  int
}

type lexer struct {
	src  string
	pos  int
	line int
	col  int
}

func (l *lexer) errf(format string, args ...any) error {
	return fmt.Errorf("line %d:%d: %s", l.line, l.col, fmt.Sprintf(format, args...))
}

func (l *lexer) peek(off int) byte {
	if l.pos+off >= len(l.src) {
		return 0
	}
	return l.src[l.pos+off]
}

func (l *lexer) advance() byte {
	c := l.src[l.pos]
	l.pos++
	if c == '\n' {
		l.line++
		l.col = 1
	} else {
		l.col++
	}
	return c
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
func isIdentPart(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }

func (l *lexer) skipSpaceAndComments() error {
	for l.pos < len(l.src) {
		c := l.peek(0)
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			l.advance()
			continue
		}
		if c == '/' && l.peek(1) == '/' {
			for l.pos < len(l.src) && l.peek(0) != '\n' {
				l.advance()
			}
			continue
		}
		if c == '/' && l.peek(1) == '*' {
			l.advance()
			l.advance()
			closed := false
			for l.pos < len(l.src) {
				if l.peek(0) == '*' && l.peek(1) == '/' {
					l.advance()
					l.advance()
					closed = true
					break
				}
				l.advance()
			}
			if !closed {
				return l.errf("unterminated block comment")
			}
			continue
		}
		break
	}
	return nil
}

func (l *lexer) lexAll() ([]token, error) {
	var toks []token
	for {
		if err := l.skipSpaceAndComments(); err != nil {
			return nil, err
		}
		line, col := l.line, l.col
		if l.pos >= len(l.src) {
			toks = append(toks, token{kind: tokEOF, line: line, col: col})
			return toks, nil
		}
		c := l.peek(0)
		switch {
		case isIdentStart(c):
			start := l.pos
			for l.pos < len(l.src) && isIdentPart(l.peek(0)) {
				l.advance()
			}
			toks = append(toks, token{kind: tokIdent, lit: l.src[start:l.pos], line: line, col: col})
		case isDigit(c):
			start := l.pos
			dot := false
			for l.pos < len(l.src) && (isDigit(l.peek(0)) || (l.peek(0) == '.' && !dot)) {
				if l.peek(0) == '.' {
					dot = true
				}
				l.advance()
			}
			raw := l.src[start:l.pos]
			n, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
				return nil, l.errf("invalid number literal %q", raw)
			}
			toks = append(toks, token{kind: tokNumber, lit: raw, num: n, line: line, col: col})
		case c == '"':
			l.advance()
			var sb strings.Builder
			closed := false
			for l.pos < len(l.src) {
				ch := l.advance()
				if ch == '"' {
					closed = true
					break
				}
				if ch == '\\' {
					if l.pos >= len(l.src) {
						return nil, l.errf("unterminated string escape")
					}
					esc := l.advance()
					switch esc {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					case '"':
						sb.WriteByte('"')
					case '\\':
						sb.WriteByte('\\')
					default:
						return nil, l.errf("unsupported string escape \\%c", esc)
					}
					continue
				}
				if ch < 0x20 {
					return nil, l.errf("control character in string literal")
				}
				sb.WriteByte(ch)
			}
			if !closed {
				return nil, l.errf("unterminated string literal")
			}
			if sb.Len() > MaxStringBytes {
				return nil, l.errf("string literal exceeds %d bytes", MaxStringBytes)
			}
			toks = append(toks, token{kind: tokString, lit: sb.String(), line: line, col: col})
		default:
			two := ""
			if l.pos+1 < len(l.src) {
				two = l.src[l.pos : l.pos+2]
			}
			switch two {
			case "==", "!=", "<=", ">=", "&&", "||", "++", "--":
				l.advance()
				l.advance()
				toks = append(toks, token{kind: tokSym, lit: two, line: line, col: col})
				continue
			}
			if strings.ContainsRune("(){}[],;:.+-*/%!=<>", rune(c)) {
				l.advance()
				toks = append(toks, token{kind: tokSym, lit: string(c), line: line, col: col})
				continue
			}
			return nil, l.errf("unexpected character %q", string(rune(c)))
		}
	}
}

// ---- AST ----------------------------------------------------------------

type expr interface{}

type numberLit struct{ val float64 }
type stringLit struct{ val string }
type boolLit struct{ val bool }
type nullLit struct{}
type identExpr struct{ name string }
type memberExpr struct {
	obj   expr
	field string
}
type indexExpr struct {
	obj   expr
	index expr
}
type unaryExpr struct {
	op string
	x  expr
}
type binaryExpr struct {
	op          string
	left, right expr
}
type lenExpr struct{ x expr }
type arrayLit struct{ elems []expr }
type objEntry struct {
	key string
	val expr
}
type objectLit struct{ entries []objEntry }

type stmt interface{}

type letStmt struct {
	name string
	expr expr
}
type assignStmt struct {
	name string
	expr expr
}
type incStmt struct {
	name string
	up   bool
}
type exprStmt struct{ expr expr }
type returnStmt struct{ expr expr }
type blockStmt struct{ stmts []stmt }
type ifStmt struct {
	cond expr
	then []stmt
	els  []stmt
}
type whileStmt struct {
	cond expr
	body []stmt
}
type forStmt struct {
	init stmt
	cond expr
	post stmt
	body []stmt
}

// ---- parser -------------------------------------------------------------

type parser struct {
	toks []token
	pos  int
}

func (p *parser) cur() token { return p.toks[p.pos] }
func (p *parser) next() token {
	t := p.toks[p.pos]
	if p.pos < len(p.toks)-1 {
		p.pos++
	}
	return t
}
func (p *parser) atSym(s string) bool { return p.cur().kind == tokSym && p.cur().lit == s }
func (p *parser) atWord(w string) bool {
	return p.cur().kind == tokIdent && p.cur().lit == w
}
func (p *parser) errf(format string, args ...any) error {
	t := p.cur()
	return fmt.Errorf("line %d:%d: %s", t.line, t.col, fmt.Sprintf(format, args...))
}
func (p *parser) expectSym(s string) error {
	if !p.atSym(s) {
		return p.errf("expected %q, got %q", s, p.cur().lit)
	}
	p.next()
	return nil
}
func (p *parser) expectIdentWord() (string, error) {
	t := p.cur()
	if t.kind != tokIdent {
		return "", p.errf("expected identifier, got %q", t.lit)
	}
	p.next()
	return t.lit, nil
}

func parseSource(src string) ([]stmt, error) {
	if len(src) > 64*1024 {
		return nil, fmt.Errorf("source exceeds %d bytes", 64*1024)
	}
	lx := &lexer{src: src, pos: 0, line: 1, col: 1}
	toks, err := lx.lexAll()
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	if !p.atWord("function") {
		return nil, p.errf("expected 'function main(params)' entry declaration")
	}
	p.next()
	name, err := p.expectIdentWord()
	if err != nil {
		return nil, err
	}
	if name != "main" {
		return nil, p.errf("entry function must be named main, got %q", name)
	}
	if err := p.expectSym("("); err != nil {
		return nil, err
	}
	param, err := p.expectIdentWord()
	if err != nil {
		return nil, err
	}
	if param != "params" {
		return nil, p.errf("entry parameter must be named params, got %q", param)
	}
	if err := p.expectSym(")"); err != nil {
		return nil, err
	}
	body, err := p.parseBlock()
	if err != nil {
		return nil, err
	}
	if p.cur().kind != tokEOF {
		return nil, p.errf("unexpected trailing token %q after entry function", p.cur().lit)
	}
	return body, nil
}

func (p *parser) parseBlock() ([]stmt, error) {
	if err := p.expectSym("{"); err != nil {
		return nil, err
	}
	var stmts []stmt
	for !p.atSym("}") {
		if p.cur().kind == tokEOF {
			return nil, p.errf("unterminated block")
		}
		s, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, s)
	}
	p.next()
	return stmts, nil
}

func (p *parser) parseStmt() (stmt, error) {
	switch {
	case p.atWord("let"):
		return p.parseLet()
	case p.atWord("if"):
		return p.parseIf()
	case p.atWord("while"):
		return p.parseWhile()
	case p.atWord("for"):
		return p.parseFor()
	case p.atWord("return"):
		p.next()
		var e expr
		if !p.atSym(";") {
			var err error
			e, err = p.parseExpr()
			if err != nil {
				return nil, err
			}
		}
		if err := p.expectSym(";"); err != nil {
			return nil, err
		}
		return returnStmt{expr: e}, nil
	case p.atSym("{"):
		stmts, err := p.parseBlock()
		if err != nil {
			return nil, err
		}
		return blockStmt{stmts: stmts}, nil
	case p.cur().kind == tokIdent && p.toks[p.pos+1].kind == tokSym && p.toks[p.pos+1].lit == "=":
		name := p.next().lit
		p.next() // '='
		if name == "params" {
			return nil, p.errf("cannot assign to params")
		}
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if err := p.expectSym(";"); err != nil {
			return nil, err
		}
		return assignStmt{name: name, expr: e}, nil
	case p.cur().kind == tokIdent && p.toks[p.pos+1].kind == tokSym &&
		(p.toks[p.pos+1].lit == "++" || p.toks[p.pos+1].lit == "--"):
		name := p.next().lit
		up := p.next().lit == "++"
		if name == "params" {
			return nil, p.errf("cannot increment params")
		}
		if err := p.expectSym(";"); err != nil {
			return nil, err
		}
		return incStmt{name: name, up: up}, nil
	default:
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.atSym("=") || p.atSym("++") || p.atSym("--") {
			return nil, p.errf("unsupported assignment target (only local variables are assignable)")
		}
		if err := p.expectSym(";"); err != nil {
			return nil, err
		}
		return exprStmt{expr: e}, nil
	}
}

func (p *parser) parseLet() (stmt, error) {
	p.next() // let
	name, err := p.expectIdentWord()
	if err != nil {
		return nil, err
	}
	if name == "params" || name == "true" || name == "false" || name == "null" {
		return nil, p.errf("invalid variable name %q", name)
	}
	if err := p.expectSym("="); err != nil {
		return nil, err
	}
	e, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if err := p.expectSym(";"); err != nil {
		return nil, err
	}
	return letStmt{name: name, expr: e}, nil
}

func (p *parser) parseIf() (stmt, error) {
	p.next() // if
	if err := p.expectSym("("); err != nil {
		return nil, err
	}
	cond, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if err := p.expectSym(")"); err != nil {
		return nil, err
	}
	thenBlock, err := p.parseBlock()
	if err != nil {
		return nil, err
	}
	var elseBlock []stmt
	if p.atWord("else") {
		p.next()
		if p.atWord("if") {
			nested, err := p.parseIf()
			if err != nil {
				return nil, err
			}
			elseBlock = []stmt{nested}
		} else {
			elseBlock, err = p.parseBlock()
			if err != nil {
				return nil, err
			}
		}
	}
	return ifStmt{cond: cond, then: thenBlock, els: elseBlock}, nil
}

func (p *parser) parseWhile() (stmt, error) {
	p.next()
	if err := p.expectSym("("); err != nil {
		return nil, err
	}
	cond, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if err := p.expectSym(")"); err != nil {
		return nil, err
	}
	body, err := p.parseBlock()
	if err != nil {
		return nil, err
	}
	return whileStmt{cond: cond, body: body}, nil
}

func (p *parser) parseForHeaderSimple() (stmt, error) {
	if p.cur().kind == tokIdent && p.toks[p.pos+1].kind == tokSym && p.toks[p.pos+1].lit == "=" {
		name := p.next().lit
		p.next()
		if name == "params" {
			return nil, p.errf("cannot assign to params")
		}
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return assignStmt{name: name, expr: e}, nil
	}
	if p.cur().kind == tokIdent && p.toks[p.pos+1].kind == tokSym &&
		(p.toks[p.pos+1].lit == "++" || p.toks[p.pos+1].lit == "--") {
		name := p.next().lit
		up := p.next().lit == "++"
		if name == "params" {
			return nil, p.errf("cannot increment params")
		}
		return incStmt{name: name, up: up}, nil
	}
	return nil, p.errf("unsupported for-loop clause; use let/assignment/++/--")
}

func (p *parser) parseFor() (stmt, error) {
	p.next()
	if err := p.expectSym("("); err != nil {
		return nil, err
	}
	var init stmt
	if p.atWord("let") {
		p.next()
		name, err := p.expectIdentWord()
		if err != nil {
			return nil, err
		}
		if name == "params" {
			return nil, p.errf("invalid variable name %q", name)
		}
		if err := p.expectSym("="); err != nil {
			return nil, err
		}
		e, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		init = letStmt{name: name, expr: e}
	} else if !p.atSym(";") {
		s, err := p.parseForHeaderSimple()
		if err != nil {
			return nil, err
		}
		init = s
	}
	if err := p.expectSym(";"); err != nil {
		return nil, err
	}
	var cond expr
	if !p.atSym(";") {
		var err error
		cond, err = p.parseExpr()
		if err != nil {
			return nil, err
		}
	}
	if err := p.expectSym(";"); err != nil {
		return nil, err
	}
	var post stmt
	if !p.atSym(")") {
		s, err := p.parseForHeaderSimple()
		if err != nil {
			return nil, err
		}
		post = s
	}
	if err := p.expectSym(")"); err != nil {
		return nil, err
	}
	body, err := p.parseBlock()
	if err != nil {
		return nil, err
	}
	return forStmt{init: init, cond: cond, post: post, body: body}, nil
}

func (p *parser) parseExpr() (expr, error) { return p.parseOr() }

func (p *parser) parseOr() (expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.atSym("||") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: "||", left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (expr, error) {
	left, err := p.parseEquality()
	if err != nil {
		return nil, err
	}
	for p.atSym("&&") {
		p.next()
		right, err := p.parseEquality()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: "&&", left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseEquality() (expr, error) {
	left, err := p.parseRelational()
	if err != nil {
		return nil, err
	}
	for p.atSym("==") || p.atSym("!=") {
		op := p.next().lit
		right, err := p.parseRelational()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseRelational() (expr, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	for p.atSym("<") || p.atSym("<=") || p.atSym(">") || p.atSym(">=") {
		op := p.next().lit
		right, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAdditive() (expr, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for p.atSym("+") || p.atSym("-") {
		op := p.next().lit
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseMultiplicative() (expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.atSym("*") || p.atSym("/") || p.atSym("%") {
		op := p.next().lit
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = binaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (expr, error) {
	if p.atSym("!") || p.atSym("-") {
		op := p.next().lit
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return unaryExpr{op: op, x: x}, nil
	}
	return p.parsePostfix()
}

func (p *parser) parsePostfix() (expr, error) {
	x, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		switch {
		case p.atSym("."):
			p.next()
			field, err := p.expectIdentWord()
			if err != nil {
				return nil, err
			}
			x = memberExpr{obj: x, field: field}
		case p.atSym("["):
			p.next()
			idx, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expectSym("]"); err != nil {
				return nil, err
			}
			x = indexExpr{obj: x, index: idx}
		case p.atSym("("):
			return nil, p.errf("function calls are not supported by the restricted VM DSL")
		case p.atSym("++") || p.atSym("--"):
			return nil, p.errf("increment/decrement is only supported as a statement")
		default:
			return x, nil
		}
	}
}

func (p *parser) parsePrimary() (expr, error) {
	t := p.cur()
	switch t.kind {
	case tokNumber:
		p.next()
		return numberLit{val: t.num}, nil
	case tokString:
		p.next()
		return stringLit{val: t.lit}, nil
	case tokIdent:
		if t.lit == "len" && p.toks[p.pos+1].kind == tokSym && p.toks[p.pos+1].lit == "(" {
			p.next() // len
			p.next() // (
			arg, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expectSym(")"); err != nil {
				return nil, err
			}
			return lenExpr{x: arg}, nil
		}
		switch t.lit {
		case "true":
			p.next()
			return boolLit{val: true}, nil
		case "false":
			p.next()
			return boolLit{val: false}, nil
		case "null":
			p.next()
			return nullLit{}, nil
		case "function", "let", "if", "else", "while", "for", "return":
			return nil, p.errf("unexpected keyword %q in expression", t.lit)
		}
		p.next()
		return identExpr{name: t.lit}, nil
	case tokSym:
		switch t.lit {
		case "(":
			p.next()
			e, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expectSym(")"); err != nil {
				return nil, err
			}
			return e, nil
		case "[":
			p.next()
			var elems []expr
			if !p.atSym("]") {
				for {
					e, err := p.parseExpr()
					if err != nil {
						return nil, err
					}
					elems = append(elems, e)
					if p.atSym(",") {
						p.next()
						if p.atSym("]") {
							break
						}
						continue
					}
					break
				}
			}
			if err := p.expectSym("]"); err != nil {
				return nil, err
			}
			return arrayLit{elems: elems}, nil
		case "{":
			p.next()
			var entries []objEntry
			if !p.atSym("}") {
				for {
					key := ""
					if p.cur().kind == tokString {
						key = p.next().lit
					} else if p.cur().kind == tokIdent {
						key = p.next().lit
					} else {
						return nil, p.errf("object key must be a string or identifier")
					}
					if err := p.expectSym(":"); err != nil {
						return nil, err
					}
					val, err := p.parseExpr()
					if err != nil {
						return nil, err
					}
					entries = append(entries, objEntry{key: key, val: val})
					if p.atSym(",") {
						p.next()
						if p.atSym("}") {
							break
						}
						continue
					}
					break
				}
			}
			if err := p.expectSym("}"); err != nil {
				return nil, err
			}
			return objectLit{entries: entries}, nil
		}
	}
	return nil, p.errf("unexpected token %q in expression", t.lit)
}

// ---- compiler ------------------------------------------------------------

type compiler struct {
	prog       *Program
	constKeys  map[string]uint16
	locals     map[string]uint8
	localOrder []string
	localUsed  map[string]bool
	paramsUsed map[string]bool
	warnings   []string
	stack      int
	maxStack   int
	returns    int
}

func newCompiler(maxSteps uint32) *compiler {
	if maxSteps == 0 {
		maxSteps = DefaultMaxSteps
	}
	return &compiler{
		prog:      &Program{Version: Version, Flags: FlagsV1, MaxSteps: maxSteps},
		constKeys: map[string]uint16{}, locals: map[string]uint8{},
		localUsed: map[string]bool{}, paramsUsed: map[string]bool{},
	}
}

func constKey(v any) string {
	switch t := v.(type) {
	case nil:
		return "z"
	case bool:
		if t {
			return "b1"
		}
		return "b0"
	case float64:
		return "n" + strconv.FormatUint(math.Float64bits(t), 16)
	case string:
		return "s" + t
	default:
		return fmt.Sprintf("x%T%v", v, v)
	}
}

func (c *compiler) addConst(v any) (uint16, error) {
	if err := validateConstant(v); err != nil {
		return 0, err
	}
	key := constKey(v)
	if idx, ok := c.constKeys[key]; ok {
		return idx, nil
	}
	if len(c.prog.Constants) >= MaxConstants {
		return 0, fmt.Errorf("constant pool exceeds %d entries", MaxConstants)
	}
	idx := uint16(len(c.prog.Constants))
	c.prog.Constants = append(c.prog.Constants, v)
	c.constKeys[key] = idx
	return idx, nil
}

func (c *compiler) push() error {
	c.stack++
	if c.stack > c.maxStack {
		c.maxStack = c.stack
	}
	if c.stack > MaxStack {
		return fmt.Errorf("expression stack exceeds %d slots", MaxStack)
	}
	return nil
}
func (c *compiler) pop() error {
	if c.stack == 0 {
		return errors.New("internal compiler error: stack underflow")
	}
	c.stack--
	return nil
}

func (c *compiler) emit(op byte, operands ...byte) (int, error) {
	pos := len(c.prog.Code)
	length := 1
	switch op {
	case OpPushConst, OpLoadParam, OpGetField, OpJmp, OpJz, OpJnz, OpMakeArray, OpMakeObject:
		length = 3
	case OpLoadLocal, OpStoreLocal:
		length = 2
	}
	if len(operands) != length-1 {
		return 0, fmt.Errorf("internal compiler error: opcode 0x%02x operand mismatch", op)
	}
	if pos+length > MaxCodeBytes {
		return 0, fmt.Errorf("compiled code exceeds %d bytes", MaxCodeBytes)
	}
	c.prog.Code = append(c.prog.Code, op)
	c.prog.Code = append(c.prog.Code, operands...)
	return pos, nil
}

func (c *compiler) emitU16(op byte, v uint16) (int, error) {
	return c.emit(op, byte(v), byte(v>>8))
}

func (c *compiler) patchJump(operandPos int, target int) error {
	if operandPos < 0 || operandPos+2 > len(c.prog.Code) {
		return errors.New("internal compiler error: bad patch position")
	}
	if target < 0 || target > len(c.prog.Code) || target > 0xFFFF {
		return fmt.Errorf("jump target %d out of range", target)
	}
	c.prog.Code[operandPos] = byte(target)
	c.prog.Code[operandPos+1] = byte(target >> 8)
	return nil
}

func (c *compiler) lookup(name string) (uint8, error) {
	idx, ok := c.locals[name]
	if !ok {
		return 0, fmt.Errorf("undeclared variable %q", name)
	}
	c.localUsed[name] = true
	return idx, nil
}

func (c *compiler) compileExpr(e expr) error {
	switch t := e.(type) {
	case numberLit:
		idx, err := c.addConst(t.val)
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpPushConst, idx); err != nil {
			return err
		}
		return c.push()
	case stringLit:
		if len(t.val) > 4096 {
			c.warnings = append(c.warnings, fmt.Sprintf("large string literal (%d bytes) inflates the module", len(t.val)))
		}
		idx, err := c.addConst(t.val)
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpPushConst, idx); err != nil {
			return err
		}
		return c.push()
	case boolLit:
		idx, err := c.addConst(t.val)
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpPushConst, idx); err != nil {
			return err
		}
		return c.push()
	case nullLit:
		idx, err := c.addConst(nil)
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpPushConst, idx); err != nil {
			return err
		}
		return c.push()
	case identExpr:
		if t.name == "params" {
			if _, err := c.emit(OpLoadParams); err != nil {
				return err
			}
			return c.push()
		}
		idx, err := c.lookup(t.name)
		if err != nil {
			return err
		}
		if _, err := c.emit(OpLoadLocal, idx); err != nil {
			return err
		}
		return c.push()
	case memberExpr:
		if id, ok := t.obj.(identExpr); ok && id.name == "params" {
			c.paramsUsed[t.field] = true
			keyIdx, err := c.addConst(t.field)
			if err != nil {
				return err
			}
			if _, err := c.emitU16(OpLoadParam, keyIdx); err != nil {
				return err
			}
			return c.push()
		}
		if err := c.compileExpr(t.obj); err != nil {
			return err
		}
		fieldIdx, err := c.addConst(t.field)
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpGetField, fieldIdx); err != nil {
			return err
		}
		return nil // pops object, pushes field
	case indexExpr:
		if err := c.compileExpr(t.obj); err != nil {
			return err
		}
		if err := c.compileExpr(t.index); err != nil {
			return err
		}
		if _, err := c.emit(OpGetIndex); err != nil {
			return err
		}
		return c.pop() // two pops, one push
	case unaryExpr:
		if err := c.compileExpr(t.x); err != nil {
			return err
		}
		switch t.op {
		case "!":
			if _, err := c.emit(OpNot); err != nil {
				return err
			}
		case "-":
			if _, err := c.emit(OpNeg); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported unary operator %q", t.op)
		}
		return nil
	case binaryExpr:
		if t.op == "&&" || t.op == "||" {
			base := c.stack
			if err := c.compileExpr(t.left); err != nil {
				return err
			}
			var jumpPos int
			var err error
			if t.op == "&&" {
				jumpPos, err = c.emitU16(OpJz, 0)
			} else {
				jumpPos, err = c.emitU16(OpJnz, 0)
			}
			if err != nil {
				return err
			}
			c.stack-- // jump pops condition
			if err := c.compileExpr(t.right); err != nil {
				return err
			}
			endJump, err := c.emitU16(OpJmp, 0)
			if err != nil {
				return err
			}
			falseTarget := len(c.prog.Code)
			if err := c.patchJump(jumpPos+1, falseTarget); err != nil {
				return err
			}
			// Short-circuit fallback constant: false for &&, true for ||.
			idx, err := c.addConst(t.op == "||")
			if err != nil {
				return err
			}
			if _, err := c.emitU16(OpPushConst, idx); err != nil {
				return err
			}
			endTarget := len(c.prog.Code)
			if err := c.patchJump(endJump+1, endTarget); err != nil {
				return err
			}
			c.stack = base + 1
			return nil
		}
		if err := c.compileExpr(t.left); err != nil {
			return err
		}
		if err := c.compileExpr(t.right); err != nil {
			return err
		}
		var op byte
		switch t.op {
		case "+":
			op = OpAdd
		case "-":
			op = OpSub
		case "*":
			op = OpMul
		case "/":
			op = OpDiv
		case "%":
			op = OpMod
		case "==":
			op = OpEq
		case "!=":
			op = OpNe
		case "<":
			op = OpLt
		case "<=":
			op = OpLe
		case ">":
			op = OpGt
		case ">=":
			op = OpGe
		default:
			return fmt.Errorf("unsupported binary operator %q", t.op)
		}
		if _, err := c.emit(op); err != nil {
			return err
		}
		return c.pop()
	case lenExpr:
		if err := c.compileExpr(t.x); err != nil {
			return err
		}
		if _, err := c.emit(OpLen); err != nil {
			return err
		}
		return nil
	case arrayLit:
		if len(t.elems) > MaxStack-1 {
			return fmt.Errorf("array literal has %d elements; limit is %d", len(t.elems), MaxStack-1)
		}
		for _, el := range t.elems {
			if err := c.compileExpr(el); err != nil {
				return err
			}
		}
		if _, err := c.emitU16(OpMakeArray, uint16(len(t.elems))); err != nil {
			return err
		}
		// Pops N, pushes one array.
		c.stack -= len(t.elems) - 1
		if c.stack < 0 {
			return errors.New("internal compiler error: array stack underflow")
		}
		return nil
	case objectLit:
		if len(t.entries) > (MaxStack-2)/2 {
			return fmt.Errorf("object literal has %d entries; limit is %d", len(t.entries), (MaxStack-2)/2)
		}
		for _, en := range t.entries {
			keyIdx, err := c.addConst(en.key)
			if err != nil {
				return err
			}
			if _, err := c.emitU16(OpPushConst, keyIdx); err != nil {
				return err
			}
			if err := c.push(); err != nil {
				return err
			}
			if err := c.compileExpr(en.val); err != nil {
				return err
			}
		}
		if _, err := c.emitU16(OpMakeObject, uint16(len(t.entries))); err != nil {
			return err
		}
		// Pops 2N, pushes one object.
		c.stack -= 2*len(t.entries) - 1
		if c.stack < 0 {
			return errors.New("internal compiler error: object stack underflow")
		}
		return nil
	default:
		return fmt.Errorf("unsupported expression node %T", e)
	}
}

func staticTruthy(e expr) (bool, bool) {
	switch t := e.(type) {
	case boolLit:
		return t.val, true
	case numberLit:
		return t.val != 0, true
	case nullLit:
		return false, true
	case stringLit:
		return t.val != "", true
	default:
		return false, false
	}
}

func (c *compiler) compileStmts(stmts []stmt) error {
	for _, s := range stmts {
		if err := c.compileStmt(s); err != nil {
			return err
		}
	}
	return nil
}

func (c *compiler) compileStmt(s stmt) error {
	base := c.stack
	switch t := s.(type) {
	case letStmt:
		if _, exists := c.locals[t.name]; exists {
			return fmt.Errorf("duplicate variable declaration %q", t.name)
		}
		if len(c.locals) >= MaxLocals {
			return fmt.Errorf("local variables exceed %d", MaxLocals)
		}
		idx := uint8(len(c.localOrder))
		c.locals[t.name] = idx
		c.localOrder = append(c.localOrder, t.name)
		if err := c.compileExpr(t.expr); err != nil {
			return err
		}
		if _, err := c.emit(OpStoreLocal, idx); err != nil {
			return err
		}
		if err := c.pop(); err != nil {
			return err
		}
		c.stack = base
		return nil
	case assignStmt:
		idx, err := c.lookup(t.name)
		if err != nil {
			return err
		}
		if err := c.compileExpr(t.expr); err != nil {
			return err
		}
		if _, err := c.emit(OpStoreLocal, idx); err != nil {
			return err
		}
		c.stack = base
		return nil
	case incStmt:
		idx, err := c.lookup(t.name)
		if err != nil {
			return err
		}
		if _, err := c.emit(OpLoadLocal, idx); err != nil {
			return err
		}
		c.stack++
		oneIdx, err := c.addConst(float64(1))
		if err != nil {
			return err
		}
		if _, err := c.emitU16(OpPushConst, oneIdx); err != nil {
			return err
		}
		c.stack++
		op := OpAdd
		if !t.up {
			op = OpSub
		}
		if _, err := c.emit(op); err != nil {
			return err
		}
		c.stack--
		if _, err := c.emit(OpStoreLocal, idx); err != nil {
			return err
		}
		c.stack = base
		return nil
	case exprStmt:
		if err := c.compileExpr(t.expr); err != nil {
			return err
		}
		if _, err := c.emit(OpPop); err != nil {
			return err
		}
		c.stack = base
		return nil
	case returnStmt:
		c.returns++
		if t.expr == nil {
			idx, err := c.addConst(nil)
			if err != nil {
				return err
			}
			if _, err := c.emitU16(OpPushConst, idx); err != nil {
				return err
			}
			c.stack++
		} else if err := c.compileExpr(t.expr); err != nil {
			return err
		}
		if _, err := c.emit(OpReturn); err != nil {
			return err
		}
		c.stack = base
		return nil
	case blockStmt:
		if err := c.compileStmts(t.stmts); err != nil {
			return err
		}
		c.stack = base
		return nil
	case ifStmt:
		if err := c.compileExpr(t.cond); err != nil {
			return err
		}
		jzPos, err := c.emitU16(OpJz, 0)
		if err != nil {
			return err
		}
		c.stack = base
		if err := c.compileStmts(t.then); err != nil {
			return err
		}
		c.stack = base
		var jmpPos int
		if len(t.els) > 0 {
			jmpPos, err = c.emitU16(OpJmp, 0)
			if err != nil {
				return err
			}
		}
		elseStart := len(c.prog.Code)
		if err := c.patchJump(jzPos+1, elseStart); err != nil {
			return err
		}
		if len(t.els) > 0 {
			if err := c.compileStmts(t.els); err != nil {
				return err
			}
			c.stack = base
			end := len(c.prog.Code)
			if err := c.patchJump(jmpPos+1, end); err != nil {
				return err
			}
		}
		return nil
	case whileStmt:
		if truthy, known := staticTruthy(t.cond); known && truthy {
			c.warnings = append(c.warnings, "while(true) is unbounded; execution relies on the VM step limit/context timeout")
		}
		loopStart := len(c.prog.Code)
		if err := c.compileExpr(t.cond); err != nil {
			return err
		}
		jzPos, err := c.emitU16(OpJz, 0)
		if err != nil {
			return err
		}
		c.stack = base
		if err := c.compileStmts(t.body); err != nil {
			return err
		}
		c.stack = base
		if _, err := c.emitU16(OpJmp, uint16(loopStart)); err != nil {
			return err
		}
		end := len(c.prog.Code)
		return c.patchJump(jzPos+1, end)
	case forStmt:
		if t.init != nil {
			if err := c.compileStmt(t.init); err != nil {
				return err
			}
		}
		if t.cond == nil {
			c.warnings = append(c.warnings, "for(;;) is unbounded; execution relies on the VM step limit/context timeout")
		} else if truthy, known := staticTruthy(t.cond); known && truthy {
			c.warnings = append(c.warnings, "for loop condition is always true; execution relies on the VM step limit/context timeout")
		}
		loopStart := len(c.prog.Code)
		c.stack = base
		if t.cond == nil {
			idx, err := c.addConst(true)
			if err != nil {
				return err
			}
			if _, err := c.emitU16(OpPushConst, idx); err != nil {
				return err
			}
			c.stack++
		} else if err := c.compileExpr(t.cond); err != nil {
			return err
		}
		jzPos, err := c.emitU16(OpJz, 0)
		if err != nil {
			return err
		}
		c.stack = base
		if err := c.compileStmts(t.body); err != nil {
			return err
		}
		c.stack = base
		if t.post != nil {
			if err := c.compileStmt(t.post); err != nil {
				return err
			}
		}
		c.stack = base
		if _, err := c.emitU16(OpJmp, uint16(loopStart)); err != nil {
			return err
		}
		end := len(c.prog.Code)
		return c.patchJump(jzPos+1, end)
	default:
		return fmt.Errorf("unsupported statement node %T", s)
	}
}

// Lint parses, compiles and reports diagnostics without executing anything.
func Lint(source string) LintResult {
	prog, info, warnings, err := compileInternal(source, CompileOptions{})
	res := LintResult{Warnings: warnings, Info: info}
	if err != nil {
		res.Errors = []string{err.Error()}
		return res
	}
	encoded, encErr := prog.Encode()
	if encErr != nil {
		res.Errors = []string{encErr.Error()}
		return res
	}
	sum := sha256.Sum256(encoded)
	info.SHA256 = hex.EncodeToString(sum[:])
	res.Info = info
	res.OK = true
	return res
}

// Compile compiles the restricted DSL with default limits.
func Compile(source string) (*Program, CompileInfo, error) {
	prog, info, _, err := compileInternal(source, CompileOptions{})
	if err != nil {
		return nil, CompileInfo{}, err
	}
	encoded, err := prog.Encode()
	if err != nil {
		return nil, CompileInfo{}, err
	}
	sum := sha256.Sum256(encoded)
	info.SHA256 = hex.EncodeToString(sum[:])
	return prog, info, nil
}

// CompileWithOptions compiles with custom options.
func CompileWithOptions(source string, opts CompileOptions) (*Program, CompileInfo, []string, error) {
	return compileInternal(source, opts)
}

func compileInternal(source string, opts CompileOptions) (*Program, CompileInfo, []string, error) {
	if len(source) > 64*1024 {
		return nil, CompileInfo{}, nil, fmt.Errorf("source exceeds %d bytes", 64*1024)
	}
	stmts, err := parseSource(source)
	if err != nil {
		return nil, CompileInfo{}, nil, err
	}
	maxSteps := opts.MaxSteps
	if maxSteps == 0 {
		maxSteps = DefaultMaxSteps
	}
	if maxSteps > MaxStepsHard {
		return nil, CompileInfo{}, nil, fmt.Errorf("max_steps %d exceeds hard limit %d", maxSteps, MaxStepsHard)
	}
	c := newCompiler(maxSteps)
	if err := c.compileStmts(stmts); err != nil {
		return nil, CompileInfo{}, c.warnings, err
	}
	if c.returns == 0 {
		c.warnings = append(c.warnings, "entry function has no return statement; result will be null")
	}
	for _, name := range c.localOrder {
		if !c.localUsed[name] {
			c.warnings = append(c.warnings, fmt.Sprintf("local variable %q is declared but never used", name))
		}
	}
	c.prog.NumLocals = uint8(len(c.localOrder))
	stack := c.maxStack
	if stack < 8 {
		stack = 8
	}
	if stack > MaxStack {
		return nil, CompileInfo{}, c.warnings, fmt.Errorf("expression stack exceeds %d slots", MaxStack)
	}
	c.prog.MaxStack = uint16(stack)
	if err := c.prog.Validate(); err != nil {
		return nil, CompileInfo{}, c.warnings, err
	}
	params := make([]string, 0, len(c.paramsUsed))
	for k := range c.paramsUsed {
		params = append(params, k)
	}
	sort.Strings(params)
	info := CompileInfo{
		Locals: len(c.localOrder), Constants: len(c.prog.Constants), CodeBytes: len(c.prog.Code),
		MaxSteps: c.prog.MaxSteps, ParamsUsed: params,
	}
	if encoded, encErr := c.prog.Encode(); encErr == nil {
		sum := sha256.Sum256(encoded)
		info.SHA256 = hex.EncodeToString(sum[:])
	}
	return c.prog, info, c.warnings, nil
}
