// Package selector implements a zero-dependency label selector parser and
// evaluator supporting Kubernetes and Calico-style boolean expressions.
package selector

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Lookup resolves label values for an endpoint or entity during selector
// evaluation. Implementations should avoid heap allocations on lookup.
type Lookup interface {
	LookupLabel(key string) (string, bool)
}

// Map adapts a map[string]string into a Lookup.
type Map map[string]string

// LookupLabel implements Lookup.
func (m Map) LookupLabel(key string) (string, bool) {
	if m == nil {
		return "", false
	}
	v, ok := m[key]
	return v, ok
}

// Selector is an immutable, compiled label selector safe for concurrent
// evaluation with zero allocations.
type Selector struct {
	expr string
	root node
}

// String returns the canonical or original expression text of the selector.
func (s *Selector) String() string {
	if s == nil {
		return ""
	}
	return s.expr
}

// Match reports whether labels satisfy the selector. A nil Selector matches
// everything.
func (s *Selector) Match(labels Lookup) bool {
	if s == nil || s.root == nil {
		return true
	}
	return s.root.eval(labels)
}

// Parse compiles a label selector expression.
//
// Supported syntax:
//   - all()
//   - has(key)
//   - key == 'value'  (single or double quotes)
//   - key != 'value'
//   - key in {'v1', 'v2'}
//   - key not in {'v1', 'v2'}
//   - boolean operators: &&, ||, !, and grouping parentheses (...)
func Parse(expr string) (*Selector, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, fmt.Errorf("selector expression must not be empty")
	}
	p := &parser{lex: lexer{src: trimmed}}
	if err := p.advance(); err != nil {
		return nil, err
	}
	root, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("invalid selector %q: %w", expr, err)
	}
	if p.cur.kind != tokEOF {
		return nil, fmt.Errorf("invalid selector %q: unexpected token %q at offset %d", expr, p.cur.val, p.cur.pos)
	}
	return &Selector{expr: trimmed, root: root}, nil
}

// All returns a Selector that matches every entity.
func All() *Selector {
	return &Selector{expr: "all()", root: allNode{}}
}

// None returns a Selector that matches no entity.
func None() *Selector {
	return &Selector{expr: "!all()", root: notNode{child: allNode{}}}
}

// Has returns a Selector matching entities that define key.
func Has(key string) (*Selector, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return &Selector{expr: fmt.Sprintf("has(%s)", key), root: hasNode{key: key}}, nil
}

// Eq returns a Selector matching entities where key == val.
func Eq(key, val string) (*Selector, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return &Selector{
		expr: fmt.Sprintf("%s == %q", key, val),
		root: eqNode{key: key, val: val},
	}, nil
}

// NotEq returns a Selector matching entities where key != val (including when
// key is absent).
func NotEq(key, val string) (*Selector, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return &Selector{
		expr: fmt.Sprintf("%s != %q", key, val),
		root: notNode{child: eqNode{key: key, val: val}},
	}, nil
}

// In returns a Selector matching entities where key's value is in vals.
func In(key string, vals ...string) (*Selector, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	set := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		set[v] = struct{}{}
	}
	sorted := slices.Sorted(maps.Keys(set))
	quoted := make([]string, len(sorted))
	for i, v := range sorted {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return &Selector{
		expr: fmt.Sprintf("%s in {%s}", key, strings.Join(quoted, ", ")),
		root: inNode{key: key, vals: set},
	}, nil
}

// NotIn returns a Selector matching entities where key's value is not in vals
// (including when key is absent).
func NotIn(key string, vals ...string) (*Selector, error) {
	s, err := In(key, vals...)
	if err != nil {
		return nil, err
	}
	return &Selector{
		expr: strings.Replace(s.expr, " in ", " not in ", 1),
		root: notNode{child: s.root},
	}, nil
}

// MatchLabels builds a Selector requiring all key/value pairs in labels to
// match. An empty map returns All().
func MatchLabels(labels map[string]string) (*Selector, error) {
	if len(labels) == 0 {
		return All(), nil
	}
	keys := slices.Sorted(maps.Keys(labels))
	parts := make([]*Selector, 0, len(keys))
	for _, k := range keys {
		s, err := Eq(k, labels[k])
		if err != nil {
			return nil, err
		}
		parts = append(parts, s)
	}
	return And(parts...), nil
}

// And combines selectors with logical AND. Nil selectors are ignored; an empty
// list returns All().
func And(sels ...*Selector) *Selector {
	var children []node
	var exprs []string
	for _, s := range sels {
		if s == nil || s.root == nil {
			continue
		}
		children = append(children, s.root)
		exprs = append(exprs, "("+s.expr+")")
	}
	if len(children) == 0 {
		return All()
	}
	if len(children) == 1 {
		return &Selector{expr: strings.TrimSuffix(strings.TrimPrefix(exprs[0], "("), ")"), root: children[0]}
	}
	return &Selector{
		expr: strings.Join(exprs, " && "),
		root: andNode{children: children},
	}
}

// Or combines selectors with logical OR. Nil selectors are ignored; an empty
// list returns None().
func Or(sels ...*Selector) *Selector {
	var children []node
	var exprs []string
	for _, s := range sels {
		if s == nil || s.root == nil {
			continue
		}
		children = append(children, s.root)
		exprs = append(exprs, "("+s.expr+")")
	}
	if len(children) == 0 {
		return None()
	}
	if len(children) == 1 {
		return &Selector{expr: strings.TrimSuffix(strings.TrimPrefix(exprs[0], "("), ")"), root: children[0]}
	}
	return &Selector{
		expr: strings.Join(exprs, " || "),
		root: orNode{children: children},
	}
}

// Not negates sel.
func Not(sel *Selector) *Selector {
	if sel == nil || sel.root == nil {
		return None()
	}
	return &Selector{
		expr: "!(" + sel.expr + ")",
		root: notNode{child: sel.root},
	}
}

// --- AST nodes ---

type node interface {
	eval(labels Lookup) bool
}

type allNode struct{}

func (allNode) eval(Lookup) bool { return true }

type hasNode struct {
	key string
}

func (n hasNode) eval(labels Lookup) bool {
	if labels == nil {
		return false
	}
	_, ok := labels.LookupLabel(n.key)
	return ok
}

type eqNode struct {
	key string
	val string
}

func (n eqNode) eval(labels Lookup) bool {
	if labels == nil {
		return false
	}
	got, ok := labels.LookupLabel(n.key)
	return ok && got == n.val
}

type inNode struct {
	key  string
	vals map[string]struct{}
}

func (n inNode) eval(labels Lookup) bool {
	if labels == nil {
		return false
	}
	got, ok := labels.LookupLabel(n.key)
	if !ok {
		return false
	}
	_, exists := n.vals[got]
	return exists
}

type notNode struct {
	child node
}

func (n notNode) eval(labels Lookup) bool {
	return !n.child.eval(labels)
}

type andNode struct {
	children []node
}

func (n andNode) eval(labels Lookup) bool {
	for _, c := range n.children {
		if !c.eval(labels) {
			return false
		}
	}
	return true
}

type orNode struct {
	children []node
}

func (n orNode) eval(labels Lookup) bool {
	for _, c := range n.children {
		if c.eval(labels) {
			return true
		}
	}
	return false
}

// --- Lexer & recursive-descent parser ---

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokAnd     // &&
	tokOr      // ||
	tokNot     // !
	tokEq      // ==
	tokNotEq   // !=
	tokLParen  // (
	tokRParen  // )
	tokLBrace  // {
	tokRBrace  // }
	tokComma   // ,
)

type token struct {
	kind tokenKind
	val  string
	pos  int
}

type lexer struct {
	src string
	pos int
}

func (l *lexer) next() (token, error) {
	for l.pos < len(l.src) {
		switch l.src[l.pos] {
		case ' ', '\t', '\n', '\r':
			l.pos++
		default:
			goto scan
		}
	}
	return token{kind: tokEOF, pos: l.pos}, nil

scan:
	start := l.pos
	ch := l.src[l.pos]
	switch ch {
	case '(':
		l.pos++
		return token{kind: tokLParen, val: "(", pos: start}, nil
	case ')':
		l.pos++
		return token{kind: tokRParen, val: ")", pos: start}, nil
	case '{':
		l.pos++
		return token{kind: tokLBrace, val: "{", pos: start}, nil
	case '}':
		l.pos++
		return token{kind: tokRBrace, val: "}", pos: start}, nil
	case ',':
		l.pos++
		return token{kind: tokComma, val: ",", pos: start}, nil
	case '&':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '&' {
			l.pos += 2
			return token{kind: tokAnd, val: "&&", pos: start}, nil
		}
		return token{}, fmt.Errorf("unexpected '&' at offset %d (expected '&&')", start)
	case '|':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '|' {
			l.pos += 2
			return token{kind: tokOr, val: "||", pos: start}, nil
		}
		return token{}, fmt.Errorf("unexpected '|' at offset %d (expected '||')", start)
	case '=':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '=' {
			l.pos += 2
			return token{kind: tokEq, val: "==", pos: start}, nil
		}
		return token{}, fmt.Errorf("unexpected '=' at offset %d (expected '==')", start)
	case '!':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '=' {
			l.pos += 2
			return token{kind: tokNotEq, val: "!=", pos: start}, nil
		}
		l.pos++
		return token{kind: tokNot, val: "!", pos: start}, nil
	case '\'', '"':
		return l.scanString(ch)
	default:
		if isIdentChar(ch) {
			return l.scanIdent(), nil
		}
		return token{}, fmt.Errorf("unexpected character %q at offset %d", ch, start)
	}
}

func (l *lexer) scanString(quote byte) (token, error) {
	start := l.pos
	l.pos++ // skip opening quote
	var b strings.Builder
	for l.pos < len(l.src) {
		ch := l.src[l.pos]
		if ch == '\\' {
			l.pos++
			if l.pos >= len(l.src) {
				return token{}, fmt.Errorf("unterminated escape sequence at offset %d", start)
			}
			esc := l.src[l.pos]
			switch esc {
			case '\\', '\'', '"':
				b.WriteByte(esc)
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			default:
				return token{}, fmt.Errorf("invalid escape \\%c at offset %d", esc, l.pos)
			}
			l.pos++
			continue
		}
		if ch == quote {
			l.pos++
			return token{kind: tokString, val: b.String(), pos: start}, nil
		}
		b.WriteByte(ch)
		l.pos++
	}
	return token{}, fmt.Errorf("unterminated string literal at offset %d", start)
}

func (l *lexer) scanIdent() token {
	start := l.pos
	for l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
		l.pos++
	}
	return token{kind: tokIdent, val: l.src[start:l.pos], pos: start}
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '.' || c == '/'
}

func validateKey(key string) error {
	if key == "" {
		return fmt.Errorf("label key must not be empty")
	}
	for i := range len(key) {
		if !isIdentChar(key[i]) {
			return fmt.Errorf("invalid character %q in label key %q", key[i], key)
		}
	}
	return nil
}

type parser struct {
	lex lexer
	cur token
}

func (p *parser) advance() error {
	tok, err := p.lex.next()
	if err != nil {
		return err
	}
	p.cur = tok
	return nil
}

func (p *parser) expect(kind tokenKind, want string) (token, error) {
	if p.cur.kind != kind {
		return token{}, fmt.Errorf("expected %s at offset %d, got %q", want, p.cur.pos, p.cur.val)
	}
	tok := p.cur
	if err := p.advance(); err != nil {
		return token{}, err
	}
	return tok, nil
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	var nodes []node
	for p.cur.kind == tokOr {
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		if nodes == nil {
			nodes = []node{left}
		}
		nodes = append(nodes, right)
	}
	if nodes != nil {
		return orNode{children: nodes}, nil
	}
	return left, nil
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	var nodes []node
	for p.cur.kind == tokAnd {
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		if nodes == nil {
			nodes = []node{left}
		}
		nodes = append(nodes, right)
	}
	if nodes != nil {
		return andNode{children: nodes}, nil
	}
	return left, nil
}

func (p *parser) parseUnary() (node, error) {
	if p.cur.kind == tokNot {
		if err := p.advance(); err != nil {
			return nil, err
		}
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	if p.cur.kind == tokLParen {
		if err := p.advance(); err != nil {
			return nil, err
		}
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tokRParen, "')'"); err != nil {
			return nil, err
		}
		return inner, nil
	}

	if p.cur.kind != tokIdent {
		return nil, fmt.Errorf("expected identifier or '(' at offset %d, got %q", p.cur.pos, p.cur.val)
	}
	ident := p.cur
	if err := p.advance(); err != nil {
		return nil, err
	}

	// Built-in function forms: all() and has(key)
	if p.cur.kind == tokLParen {
		if err := p.advance(); err != nil {
			return nil, err
		}
		switch ident.val {
		case "all":
			if _, err := p.expect(tokRParen, "')'"); err != nil {
				return nil, err
			}
			return allNode{}, nil
		case "has":
			keyTok, err := p.expect(tokIdent, "label key")
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(tokRParen, "')'"); err != nil {
				return nil, err
			}
			return hasNode{key: keyTok.val}, nil
		default:
			return nil, fmt.Errorf("unknown selector function %q at offset %d", ident.val, ident.pos)
		}
	}

	// Binary comparison forms: ==, !=, in, not in
	switch p.cur.kind {
	case tokEq:
		if err := p.advance(); err != nil {
			return nil, err
		}
		valTok, err := p.expect(tokString, "string literal")
		if err != nil {
			return nil, err
		}
		return eqNode{key: ident.val, val: valTok.val}, nil
	case tokNotEq:
		if err := p.advance(); err != nil {
			return nil, err
		}
		valTok, err := p.expect(tokString, "string literal")
		if err != nil {
			return nil, err
		}
		return notNode{child: eqNode{key: ident.val, val: valTok.val}}, nil
	case tokIdent:
		negated := false
		if p.cur.val == "not" {
			negated = true
			if err := p.advance(); err != nil {
				return nil, err
			}
		}
		if p.cur.kind != tokIdent || p.cur.val != "in" {
			return nil, fmt.Errorf("expected 'in' operator at offset %d, got %q", p.cur.pos, p.cur.val)
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
		vals, err := p.parseStringSet()
		if err != nil {
			return nil, err
		}
		var n node = inNode{key: ident.val, vals: vals}
		if negated {
			n = notNode{child: n}
		}
		return n, nil
	default:
		return nil, fmt.Errorf("expected operator after %q at offset %d, got %q", ident.val, p.cur.pos, p.cur.val)
	}
}

func (p *parser) parseStringSet() (map[string]struct{}, error) {
	if _, err := p.expect(tokLBrace, "'{'"); err != nil {
		return nil, err
	}
	vals := make(map[string]struct{})
	if p.cur.kind == tokRBrace {
		if err := p.advance(); err != nil {
			return nil, err
		}
		return vals, nil
	}
	for {
		strTok, err := p.expect(tokString, "string literal")
		if err != nil {
			return nil, err
		}
		vals[strTok.val] = struct{}{}
		if p.cur.kind == tokComma {
			if err := p.advance(); err != nil {
				return nil, err
			}
			// Allow trailing comma before '}'
			if p.cur.kind == tokRBrace {
				break
			}
			continue
		}
		break
	}
	if _, err := p.expect(tokRBrace, "'}'"); err != nil {
		return nil, err
	}
	return vals, nil
}
