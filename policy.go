package firecore

import (
	"cmp"
	"fmt"
	"math"
	"slices"

	"github.com/mazdakn/firecore/selector"
)

// Policy is an immutable, compiled collection of sequentially evaluated Rules
// scoped by an optional traffic Direction and endpoint label Selector.
type Policy struct {
	name      string
	order     float64
	direction Direction
	sel       *selector.Selector
	rules     []*Rule
	source    *SourceRef
}

func compilePolicy(cfg PolicyConfig, snap *SetSnapshot) (*Policy, error) {
	if math.IsNaN(cfg.Order) || math.IsInf(cfg.Order, 0) {
		return nil, fmt.Errorf("policy %q: order must be a finite number", cfg.Name)
	}
	if err := cfg.Direction.Validate(); err != nil {
		return nil, fmt.Errorf("policy %q: %w", cfg.Name, err)
	}
	var (
		sel *selector.Selector
		err error
	)
	if cfg.Selector != "" {
		sel, err = selector.Parse(cfg.Selector)
		if err != nil {
			return nil, fmt.Errorf("policy %q: selector: %w", cfg.Name, err)
		}
	}

	rules := make([]*Rule, 0, len(cfg.Rules))
	seen := make(map[string]struct{}, len(cfg.Rules))
	for i, rc := range cfg.Rules {
		if rc.Name != "" {
			if _, dup := seen[rc.Name]; dup {
				return nil, fmt.Errorf("policy %q: duplicate rule name %q", cfg.Name, rc.Name)
			}
			seen[rc.Name] = struct{}{}
		}
		r, err := compileRule(rc, snap, true)
		if err != nil {
			label := rc.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			return nil, fmt.Errorf("policy %q: rule %s: %w", cfg.Name, label, err)
		}
		rules = append(rules, r)
	}

	slices.SortStableFunc(rules, func(a, b *Rule) int {
		return cmp.Compare(a.order, b.order)
	})

	return &Policy{
		name:      cfg.Name,
		order:     cfg.Order,
		direction: cfg.Direction,
		sel:       sel,
		rules:     rules,
		source:    cfg.Source.Clone(),
	}, nil
}

// Name returns the policy's identifier.
func (p *Policy) Name() string { return p.name }

// Order returns the policy's ascending evaluation priority within its tier.
func (p *Policy) Order() float64 { return p.order }

// Direction returns the policy's direction scope (Any, Ingress, or Egress).
func (p *Policy) Direction() Direction { return p.direction }

// Selector returns the policy's compiled endpoint label selector, or nil if
// unscoped.
func (p *Policy) Selector() *selector.Selector { return p.sel }

// Source returns a copy of the policy's optional provenance reference.
func (p *Policy) Source() *SourceRef { return p.source.Clone() }

// Rules returns a snapshot copy of the policy's ordered rules.
func (p *Policy) Rules() []*Rule {
	if len(p.rules) == 0 {
		return nil
	}
	return slices.Clone(p.rules)
}

func (p *Policy) selects(pkt *Packet) (bool, string) {
	if p.direction != DirectionAny && pkt.Direction != p.direction {
		return false, "direction_mismatch"
	}
	if p.sel != nil && !p.sel.Match(pkt.TargetLabels) {
		return false, "selector_mismatch"
	}
	return true, ""
}
