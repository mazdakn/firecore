package firecore

import (
	"cmp"
	"fmt"
	"math"
	"slices"
)

// Tier is an immutable, ordered group of Policies evaluated sequentially.
type Tier struct {
	name           string
	order          float64
	defaultAction  Action
	applyDefaultOn IsolationMode
	policies       []*Policy
	source         *SourceRef
}

func compileTier(cfg TierConfig, snap *SetSnapshot) (*Tier, error) {
	if math.IsNaN(cfg.Order) || math.IsInf(cfg.Order, 0) {
		return nil, fmt.Errorf("tier %q: order must be a finite number", cfg.Name)
	}
	if err := cfg.DefaultAction.ValidateTierDefault(); err != nil {
		return nil, fmt.Errorf("tier %q: %w", cfg.Name, err)
	}
	if err := cfg.ApplyDefaultOn.Validate(); err != nil {
		return nil, fmt.Errorf("tier %q: %w", cfg.Name, err)
	}

	policies := make([]*Policy, 0, len(cfg.Policies))
	seen := make(map[string]struct{}, len(cfg.Policies))
	for i, pc := range cfg.Policies {
		if pc.Name != "" {
			if _, dup := seen[pc.Name]; dup {
				return nil, fmt.Errorf("tier %q: duplicate policy name %q", cfg.Name, pc.Name)
			}
			seen[pc.Name] = struct{}{}
		}
		pol, err := compilePolicy(pc, snap)
		if err != nil {
			label := pc.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			return nil, fmt.Errorf("tier %q: %s: %w", cfg.Name, label, err)
		}
		policies = append(policies, pol)
	}

	slices.SortStableFunc(policies, func(a, b *Policy) int {
		return cmp.Compare(a.order, b.order)
	})

	return &Tier{
		name:           cfg.Name,
		order:          cfg.Order,
		defaultAction:  cfg.DefaultAction,
		applyDefaultOn: cfg.ApplyDefaultOn,
		policies:       policies,
		source:         cfg.Source.Clone(),
	}, nil
}

// Name returns the tier's identifier.
func (t *Tier) Name() string { return t.name }

// Order returns the tier's ascending evaluation priority.
func (t *Tier) Order() float64 { return t.order }

// DefaultAction returns the tier's fallback action.
func (t *Tier) DefaultAction() Action { return t.defaultAction }

// ApplyDefaultOn returns the tier's isolation mode.
func (t *Tier) ApplyDefaultOn() IsolationMode { return t.applyDefaultOn }

// Source returns a copy of the tier's optional provenance reference.
func (t *Tier) Source() *SourceRef { return t.source.Clone() }

// Policies returns a snapshot copy of the tier's ordered policies.
func (t *Tier) Policies() []*Policy {
	if len(t.policies) == 0 {
		return nil
	}
	return slices.Clone(t.policies)
}
