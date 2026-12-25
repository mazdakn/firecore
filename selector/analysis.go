package selector

import (
	"maps"
	"slices"
	"strconv"
)

// NodeKind identifies the operator type of an exported AST node.
type NodeKind string

const (
	KindAll NodeKind = "all"
	KindHas NodeKind = "has"
	KindEq  NodeKind = "eq"
	KindIn  NodeKind = "in"
	KindNot NodeKind = "not"
	KindAnd NodeKind = "and"
	KindOr  NodeKind = "or"
)

// AST is a read-only, immutable snapshot of a compiled Selector expression tree
// suitable for static analysis and linting.
type AST struct {
	Kind     NodeKind
	Key      string
	Value    string
	Values   []string
	Children []AST
}

// AST returns an immutable read-only syntax tree of s. A nil selector returns
// KindAll.
func (s *Selector) AST() AST {
	if s == nil || s.root == nil {
		return AST{Kind: KindAll}
	}
	return nodeToAST(s.root)
}

func nodeToAST(n node) AST {
	switch x := n.(type) {
	case allNode:
		return AST{Kind: KindAll}
	case hasNode:
		return AST{Kind: KindHas, Key: x.key}
	case eqNode:
		return AST{Kind: KindEq, Key: x.key, Value: x.val}
	case inNode:
		return AST{Kind: KindIn, Key: x.key, Values: slices.Sorted(maps.Keys(x.vals))}
	case notNode:
		return AST{Kind: KindNot, Children: []AST{nodeToAST(x.child)}}
	case andNode:
		ch := make([]AST, len(x.children))
		for i, c := range x.children {
			ch[i] = nodeToAST(c)
		}
		return AST{Kind: KindAnd, Children: ch}
	case orNode:
		ch := make([]AST, len(x.children))
		for i, c := range x.children {
			ch[i] = nodeToAST(c)
		}
		return AST{Kind: KindOr, Children: ch}
	default:
		return AST{Kind: KindAll}
	}
}

// Keys returns the sorted list of unique label keys referenced by s.
func (s *Selector) Keys() []string {
	if s == nil || s.root == nil {
		return nil
	}
	seen := make(map[string]struct{})
	collectKeys(s.root, seen)
	if len(seen) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(seen))
}

func collectKeys(n node, seen map[string]struct{}) {
	switch x := n.(type) {
	case hasNode:
		seen[x.key] = struct{}{}
	case eqNode:
		seen[x.key] = struct{}{}
	case inNode:
		seen[x.key] = struct{}{}
	case notNode:
		collectKeys(x.child, seen)
	case andNode:
		for _, c := range x.children {
			collectKeys(c, seen)
		}
	case orNode:
		for _, c := range x.children {
			collectKeys(c, seen)
		}
	}
}

// --- Exact finite-domain satisfiability & subsumption solver ---

type triBool uint8

const (
	triUnknown triBool = iota
	triFalse
	triTrue
)

type symVal struct {
	assigned bool
	present  bool
	value    string
}

const maxSolverSteps = 200_000

type solver struct {
	root    node
	keys    []string
	keyIdx  map[string]int
	domains [][]symVal // per key index: absent, each literal, plus a fresh "other" value
	assign  []symVal
	steps   int
	aborted bool
}

func newSolver(root node) *solver {
	valSets := make(map[string]map[string]struct{})
	collectKeyValues(root, valSets)
	keys := slices.Sorted(maps.Keys(valSets))
	keyIdx := make(map[string]int, len(keys))
	domains := make([][]symVal, len(keys))
	for i, k := range keys {
		keyIdx[k] = i
		lits := slices.Sorted(maps.Keys(valSets[k]))
		dom := make([]symVal, 0, len(lits)+2)
		for _, lit := range lits {
			dom = append(dom, symVal{assigned: true, present: true, value: lit})
		}
		dom = append(dom, symVal{assigned: true, present: true, value: freshOtherValue(valSets[k])})
		dom = append(dom, symVal{assigned: true, present: false})
		domains[i] = dom
	}
	return &solver{
		root:    root,
		keys:    keys,
		keyIdx:  keyIdx,
		domains: domains,
		assign:  make([]symVal, len(keys)),
	}
}

func freshOtherValue(used map[string]struct{}) string {
	cand := "__other__"
	for i := 0; ; i++ {
		if _, exists := used[cand]; !exists {
			return cand
		}
		cand = "__other_" + strconv.Itoa(i) + "__"
	}
}

func collectKeyValues(n node, out map[string]map[string]struct{}) {
	ensure := func(k string) map[string]struct{} {
		m, ok := out[k]
		if !ok {
			m = make(map[string]struct{})
			out[k] = m
		}
		return m
	}
	switch x := n.(type) {
	case hasNode:
		ensure(x.key)
	case eqNode:
		ensure(x.key)[x.val] = struct{}{}
	case inNode:
		m := ensure(x.key)
		for v := range x.vals {
			m[v] = struct{}{}
		}
	case notNode:
		collectKeyValues(x.child, out)
	case andNode:
		for _, c := range x.children {
			collectKeyValues(c, out)
		}
	case orNode:
		for _, c := range x.children {
			collectKeyValues(c, out)
		}
	}
}

// eval3 evaluates n under the partial assignment s.assign, returning the 3-valued
// result and the index of the first unassigned key encountered if unknown.
func (s *solver) eval3(n node) (triBool, int) {
	switch x := n.(type) {
	case allNode:
		return triTrue, -1
	case hasNode:
		idx := s.keyIdx[x.key]
		a := s.assign[idx]
		if !a.assigned {
			return triUnknown, idx
		}
		if a.present {
			return triTrue, -1
		}
		return triFalse, -1
	case eqNode:
		idx := s.keyIdx[x.key]
		a := s.assign[idx]
		if !a.assigned {
			return triUnknown, idx
		}
		if a.present && a.value == x.val {
			return triTrue, -1
		}
		return triFalse, -1
	case inNode:
		idx := s.keyIdx[x.key]
		a := s.assign[idx]
		if !a.assigned {
			return triUnknown, idx
		}
		if a.present {
			if _, ok := x.vals[a.value]; ok {
				return triTrue, -1
			}
		}
		return triFalse, -1
	case notNode:
		v, pick := s.eval3(x.child)
		switch v {
		case triTrue:
			return triFalse, -1
		case triFalse:
			return triTrue, -1
		default:
			return triUnknown, pick
		}
	case andNode:
		firstUnknown := -1
		for _, c := range x.children {
			v, pick := s.eval3(c)
			if v == triFalse {
				return triFalse, -1
			}
			if v == triUnknown && firstUnknown == -1 {
				firstUnknown = pick
			}
		}
		if firstUnknown == -1 {
			return triTrue, -1
		}
		return triUnknown, firstUnknown
	case orNode:
		firstUnknown := -1
		for _, c := range x.children {
			v, pick := s.eval3(c)
			if v == triTrue {
				return triTrue, -1
			}
			if v == triUnknown && firstUnknown == -1 {
				firstUnknown = pick
			}
		}
		if firstUnknown == -1 {
			return triFalse, -1
		}
		return triUnknown, firstUnknown
	default:
		return triTrue, -1
	}
}

func (s *solver) search() bool {
	s.steps++
	if s.steps > maxSolverSteps {
		s.aborted = true
		return false
	}
	v, pick := s.eval3(s.root)
	switch v {
	case triTrue:
		return true
	case triFalse:
		return false
	}
	if pick < 0 {
		return false
	}
	for _, cand := range s.domains[pick] {
		s.assign[pick] = cand
		if s.search() {
			return true
		}
		if s.aborted {
			s.assign[pick] = symVal{}
			return false
		}
	}
	s.assign[pick] = symVal{}
	return false
}

func (s *solver) witnessMap() Map {
	out := make(Map)
	for i, a := range s.assign {
		if a.assigned && a.present {
			out[s.keys[i]] = a.value
		}
	}
	return out
}

func effectiveRoot(s *Selector) node {
	if s == nil || s.root == nil {
		return allNode{}
	}
	return s.root
}

func solveSat(root node) (witness Map, sat bool, decided bool) {
	sol := newSolver(root)
	if sol.search() {
		return sol.witnessMap(), true, true
	}
	if sol.aborted {
		return nil, false, false
	}
	return nil, false, true
}

// Witness returns a concrete label map satisfying s if one exists.
func (s *Selector) Witness() (Map, bool) {
	w, sat, decided := solveSat(effectiveRoot(s))
	if !decided || !sat {
		return nil, false
	}
	return w, true
}

// IsSatisfiable reports whether there exists at least one label map matching s.
// If the expression exceeds the solver step budget, it conservatively returns
// true to avoid false-positive dead-selector findings.
func (s *Selector) IsSatisfiable() bool {
	_, sat, decided := solveSat(effectiveRoot(s))
	if !decided {
		return true
	}
	return sat
}

// IsTautology reports whether s matches every possible label map.
func (s *Selector) IsTautology() bool {
	_, sat, decided := solveSat(notNode{child: effectiveRoot(s)})
	if !decided {
		return false
	}
	return !sat
}

// Overlaps reports whether there exists a label map matched by both s and other.
func (s *Selector) Overlaps(other *Selector) bool {
	root := andNode{children: []node{effectiveRoot(s), effectiveRoot(other)}}
	_, sat, decided := solveSat(root)
	if !decided {
		return true
	}
	return sat
}

// SubsetOf reports whether every label map matched by s is also matched by
// other (i.e. s => other). If the solver step budget is exceeded, it
// conservatively returns false to avoid false-positive shadowing findings.
func (s *Selector) SubsetOf(other *Selector) bool {
	root := andNode{children: []node{
		effectiveRoot(s),
		notNode{child: effectiveRoot(other)},
	}}
	_, sat, decided := solveSat(root)
	if !decided {
		return false
	}
	return !sat
}

// Equal reports whether s and other match the exact same set of label maps.
func (s *Selector) Equal(other *Selector) bool {
	return s.SubsetOf(other) && other.SubsetOf(s)
}
