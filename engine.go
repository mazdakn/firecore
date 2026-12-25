package firecore

import (
	"cmp"
	"fmt"
	"slices"
)

// TraceEventKind identifies the stage or decision recorded in a TraceEvent.
type TraceEventKind string

const (
	TraceTierEnter     TraceEventKind = "tier_enter"
	TraceTierPass      TraceEventKind = "tier_pass"
	TraceTierDefault   TraceEventKind = "tier_default"
	TracePolicySelect  TraceEventKind = "policy_select"
	TracePolicySkip    TraceEventKind = "policy_skip"
	TraceRuleMatch     TraceEventKind = "rule_match"
	TraceRuleMiss      TraceEventKind = "rule_miss"
	TraceRuleLog       TraceEventKind = "rule_log"
	TraceEngineDefault TraceEventKind = "engine_default"
)

// TraceEvent records a single step during Engine.Evaluate.
type TraceEvent struct {
	Kind     TraceEventKind    `json:"kind"`
	Tier     string            `json:"tier,omitempty"`
	Policy   string            `json:"policy,omitempty"`
	Rule     string            `json:"rule,omitempty"`
	Action   Action            `json:"action,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	Source   *SourceRef        `json:"source,omitempty"`
	Criteria []CriterionResult `json:"criteria,omitempty"`
}

// MatchRef identifies a rule matched during evaluation (used in Result.Matches
// when WithMatchAll is enabled).
type MatchRef struct {
	Tier   string     `json:"tier,omitempty"`
	Policy string     `json:"policy,omitempty"`
	Rule   string     `json:"rule,omitempty"`
	Action Action     `json:"action"`
	Source *SourceRef `json:"source,omitempty"`
}

// Result is the structured outcome of Engine.Evaluate.
type Result struct {
	// Verdict is the action reached by a matching rule or tier default, or
	// Undecided if evaluation fell through to Engine.DefaultAction.
	Verdict Action `json:"verdict"`
	// FinalAction is the effective decision (Accept or Drop) after applying
	// Engine.DefaultAction when Verdict is Undecided.
	FinalAction Action `json:"final_action"`

	MatchedTier   string     `json:"matched_tier,omitempty"`
	MatchedPolicy string     `json:"matched_policy,omitempty"`
	MatchedRule   *Rule      `json:"-"`
	MatchedRuleID string     `json:"matched_rule,omitempty"`
	Source        *SourceRef `json:"source,omitempty"`

	// Logs contains every non-terminal Log rule hit during evaluation.
	Logs []TraceEvent `json:"logs,omitempty"`
	// Matches records all matching rules (populated with all hits under
	// WithMatchAll, or the winning hit in standard mode).
	Matches []MatchRef `json:"matches,omitempty"`
	// Trace lists every evaluation step in order.
	Trace []TraceEvent `json:"trace,omitempty"`
}

type evalOptions struct {
	dryRun   bool
	detailed bool
	matchAll bool
}

// EvalOption customizes Engine.Evaluate behavior.
type EvalOption func(*evalOptions)

// WithDryRun evaluates without incrementing atomic Rule packet/byte counters.
func WithDryRun() EvalOption {
	return func(o *evalOptions) { o.dryRun = true }
}

// WithDetailedTrace attaches per-criterion pass/fail results to every evaluated
// rule event in Result.Trace.
func WithDetailedTrace() EvalOption {
	return func(o *evalOptions) { o.detailed = true }
}

// WithMatchAll continues evaluating remaining rules, policies, and tiers after
// a terminal match (or Pass) to surface shadowed or overlapping rules. Verdict
// and FinalAction still reflect the first effective decision.
func WithMatchAll() EvalOption {
	return func(o *evalOptions) { o.matchAll = true }
}

// Engine is an immutable, lock-free firewall evaluation engine implementing
// sequential rule matching within scoped Policies and ordered Tiers.
type Engine struct {
	name          string
	defaultAction Action
	tiers         []*Tier
	sets          *SetSnapshot

	// flatFastPath is enabled when the Engine consists of a single unscoped
	// policy without Pass/Log rules, allowing EvaluateFast to execute a tight
	// rule loop with zero tier/policy overhead.
	flatFastPath bool
	flatRules    []*Rule
	flatDefault  Action
}

// NewEngine validates and compiles cfg into an immutable Engine.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	if cfg.Version != "" && cfg.Version != IRVersionV1 {
		return nil, fmt.Errorf("unsupported IR version %q (supported: %q)", cfg.Version, IRVersionV1)
	}
	if err := cfg.DefaultAction.ValidateEngineDefault(); err != nil {
		return nil, err
	}

	name := cfg.Name
	if name == "" {
		name = "firecore"
	}
	defAction := cfg.DefaultAction
	if defAction == Undecided {
		defAction = Accept
	}

	sets, err := CompileSets(cfg.Sets)
	if err != nil {
		return nil, err
	}

	tiers := make([]*Tier, 0, len(cfg.Tiers))
	seen := make(map[string]struct{}, len(cfg.Tiers))
	for i, tc := range cfg.Tiers {
		if tc.Name != "" {
			if _, dup := seen[tc.Name]; dup {
				return nil, fmt.Errorf("duplicate tier name %q", tc.Name)
			}
			seen[tc.Name] = struct{}{}
		}
		t, err := compileTier(tc, sets)
		if err != nil {
			label := tc.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			return nil, fmt.Errorf("tier %s: %w", label, err)
		}
		tiers = append(tiers, t)
	}

	slices.SortStableFunc(tiers, func(a, b *Tier) int {
		return cmp.Compare(a.order, b.order)
	})

	eng := &Engine{
		name:          name,
		defaultAction: defAction,
		tiers:         tiers,
		sets:          sets,
	}
	eng.initFastPath()
	return eng, nil
}

func (e *Engine) initFastPath() {
	if len(e.tiers) != 1 {
		return
	}
	t := e.tiers[0]
	if len(t.policies) != 1 {
		return
	}
	p := t.policies[0]
	if p.direction != DirectionAny || p.sel != nil {
		return
	}
	for _, r := range p.rules {
		if r.action == Pass || r.action == Log {
			return
		}
	}
	flatDef := e.defaultAction
	if t.defaultAction == Accept || t.defaultAction == Drop {
		flatDef = t.defaultAction
	}
	e.flatFastPath = true
	e.flatRules = p.rules
	e.flatDefault = flatDef
}

// Name returns the engine's identifier.
func (e *Engine) Name() string { return e.name }

// DefaultAction returns the engine's fallback action (Accept or Drop).
func (e *Engine) DefaultAction() Action { return e.defaultAction }

// Tiers returns a snapshot copy of the engine's ordered tiers.
func (e *Engine) Tiers() []*Tier {
	if len(e.tiers) == 0 {
		return nil
	}
	return slices.Clone(e.tiers)
}

// Sets returns the engine's initial compiled SetSnapshot.
func (e *Engine) Sets() *SetSnapshot { return e.sets }

// EvaluateFast evaluates pkt against the engine on the zero-allocation hot
// path, updating atomic rule counters and returning the effective verdict
// (Accept or Drop). Returns Undecided if pkt is nil.
func (e *Engine) EvaluateFast(pkt *Packet) Action {
	return e.EvaluateFastWithSets(pkt, e.sets)
}

// EvaluateFastWithSets evaluates pkt using the provided SetSnapshot on the
// zero-allocation hot path, returning Accept or Drop (or Undecided if pkt is
// nil).
func (e *Engine) EvaluateFastWithSets(pkt *Packet, snap *SetSnapshot) Action {
	if pkt == nil {
		return Undecided
	}
	if e.flatFastPath {
		for _, r := range e.flatRules {
			if r.match(pkt, snap, false) {
				return r.action
			}
		}
		return e.flatDefault
	}

	for _, t := range e.tiers {
		selected := false
		passed := false
		for _, p := range t.policies {
			ok, _ := p.selects(pkt)
			if !ok {
				continue
			}
			selected = true
			for _, r := range p.rules {
				if !r.match(pkt, snap, false) {
					continue
				}
				switch r.action {
				case Accept, Drop:
					return r.action
				case Pass:
					passed = true
				case Log:
					// Non-terminal; counters already updated.
				}
				if passed {
					break
				}
			}
			if passed {
				break
			}
		}
		if passed {
			continue
		}
		if t.applyDefaultOn == DefaultAlways || (t.applyDefaultOn == DefaultSelectedOnly && selected) {
			if t.defaultAction == Accept || t.defaultAction == Drop {
				return t.defaultAction
			}
		}
	}
	return e.defaultAction
}

// Evaluate inspects pkt against every applicable tier, policy, and rule,
// producing a structured Result with trace events.
func (e *Engine) Evaluate(pkt *Packet, opts ...EvalOption) (*Result, error) {
	return e.EvaluateWithSets(pkt, e.sets, opts...)
}

// EvaluateWithSets evaluates pkt using snap for named set lookups and returns a
// structured Result with trace events.
func (e *Engine) EvaluateWithSets(pkt *Packet, snap *SetSnapshot, opts ...EvalOption) (*Result, error) {
	if pkt == nil {
		return nil, fmt.Errorf("evaluate: nil packet")
	}
	var cfg evalOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	res := &Result{}
	decided := false

	for _, t := range e.tiers {
		res.Trace = append(res.Trace, TraceEvent{
			Kind:   TraceTierEnter,
			Tier:   t.name,
			Source: t.source.Clone(),
		})
		selected := false
		passed := false

		for _, p := range t.policies {
			ok, skipReason := p.selects(pkt)
			if !ok {
				res.Trace = append(res.Trace, TraceEvent{
					Kind:   TracePolicySkip,
					Tier:   t.name,
					Policy: p.name,
					Reason: skipReason,
					Source: p.source.Clone(),
				})
				continue
			}
			selected = true
			res.Trace = append(res.Trace, TraceEvent{
				Kind:   TracePolicySelect,
				Tier:   t.name,
				Policy: p.name,
				Source: p.source.Clone(),
			})

			for _, r := range p.rules {
				var (
					matched  bool
					criteria []CriterionResult
				)
				if cfg.detailed {
					matched, criteria = r.matchDetailed(pkt, snap, cfg.dryRun)
				} else {
					matched = r.match(pkt, snap, cfg.dryRun)
				}
				if !matched {
					res.Trace = append(res.Trace, TraceEvent{
						Kind:     TraceRuleMiss,
						Tier:     t.name,
						Policy:   p.name,
						Rule:     r.name,
						Action:   r.action,
						Source:   r.source.Clone(),
						Criteria: criteria,
					})
					continue
				}

				if r.action == Log {
					ev := TraceEvent{
						Kind:     TraceRuleLog,
						Tier:     t.name,
						Policy:   p.name,
						Rule:     r.name,
						Action:   Log,
						Source:   r.source.Clone(),
						Criteria: criteria,
					}
					res.Trace = append(res.Trace, ev)
					if !decided && !passed {
						res.Logs = append(res.Logs, ev)
					}
					res.Matches = append(res.Matches, MatchRef{
						Tier:   t.name,
						Policy: p.name,
						Rule:   r.name,
						Action: Log,
						Source: r.source.Clone(),
					})
					continue
				}

				res.Matches = append(res.Matches, MatchRef{
					Tier:   t.name,
					Policy: p.name,
					Rule:   r.name,
					Action: r.action,
					Source: r.source.Clone(),
				})

				if r.action == Pass {
					res.Trace = append(res.Trace, TraceEvent{
						Kind:     TraceTierPass,
						Tier:     t.name,
						Policy:   p.name,
						Rule:     r.name,
						Action:   Pass,
						Source:   r.source.Clone(),
						Criteria: criteria,
					})
					passed = true
					if !cfg.matchAll {
						break
					}
					continue
				}

				// Terminal Accept or Drop
				res.Trace = append(res.Trace, TraceEvent{
					Kind:     TraceRuleMatch,
					Tier:     t.name,
					Policy:   p.name,
					Rule:     r.name,
					Action:   r.action,
					Source:   r.source.Clone(),
					Criteria: criteria,
				})
				if !decided && !passed {
					decided = true
					res.Verdict = r.action
					res.FinalAction = r.action
					res.MatchedTier = t.name
					res.MatchedPolicy = p.name
					res.MatchedRule = r
					res.MatchedRuleID = r.name
					res.Source = ruleOrParentSource(r, p, t)
				}
				if !cfg.matchAll {
					return res, nil
				}
			}

			if passed && !cfg.matchAll {
				break
			}
		}

		if passed {
			continue
		}

		if t.applyDefaultOn == DefaultAlways || (t.applyDefaultOn == DefaultSelectedOnly && selected) {
			if t.defaultAction == Accept || t.defaultAction == Drop {
				res.Trace = append(res.Trace, TraceEvent{
					Kind:   TraceTierDefault,
					Tier:   t.name,
					Action: t.defaultAction,
					Reason: t.applyDefaultOn.String(),
					Source: t.source.Clone(),
				})
				if !decided {
					decided = true
					res.Verdict = t.defaultAction
					res.FinalAction = t.defaultAction
					res.MatchedTier = t.name
					res.Source = t.source.Clone()
				}
				if !cfg.matchAll {
					return res, nil
				}
			}
		}
	}

	if !decided {
		res.Verdict = Undecided
		res.FinalAction = e.defaultAction
		res.Trace = append(res.Trace, TraceEvent{
			Kind:   TraceEngineDefault,
			Action: e.defaultAction,
		})
	}
	return res, nil
}

func ruleOrParentSource(r *Rule, p *Policy, t *Tier) *SourceRef {
	if r.source != nil {
		return r.source.Clone()
	}
	if p.source != nil {
		return p.source.Clone()
	}
	return t.source.Clone()
}
