package lint

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mazdakn/firecore"
)

const defaultBroadPortThreshold = 1000

// BuiltinRules returns metadata for every built-in lint rule, sorted by ID.
func BuiltinRules() []RuleMeta {
	return slices.Clone(builtinRuleCatalog)
}

var builtinRuleCatalog = []RuleMeta{
	// Structural / Hygiene (FC0xx)
	{
		ID:              "FC001",
		Name:            "unused-set",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "A named set is defined in sets but never referenced by any rule.",
	},
	{
		ID:              "FC002",
		Name:            "empty-set",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "A named set or inline CIDR expression resolves to an empty set.",
	},
	{
		ID:              "FC003",
		Name:            "empty-policy",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "A policy has no rules and does not perform default-deny isolation.",
	},
	{
		ID:              "FC004",
		Name:            "empty-tier",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "A tier has no policies and apply_default_on is selected_only, so it has no effect.",
	},
	{
		ID:              "FC005",
		Name:            "tied-order",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "Sibling tiers, policies, or rules share duplicate explicit orders or mix explicit and default orders.",
	},
	{
		ID:              "FC006",
		Name:            "proto-criteria-mismatch",
		Category:        "hygiene",
		DefaultSeverity: SeverityWarning,
		Description:     "L4/ICMP match criteria do not match the rule's declared protocol constraints.",
	},
	{
		ID:              "FC007",
		Name:            "contradictory-criteria",
		Category:        "correctness",
		DefaultSeverity: SeverityError,
		Description:     "A rule's own criteria are mutually contradictory so it can never match any packet.",
	},
	{
		ID:              "FC008",
		Name:            "unsatisfiable-selector",
		Category:        "correctness",
		DefaultSeverity: SeverityError,
		Description:     "A policy selector is logically unsatisfiable and can never select any endpoint.",
	},

	// Semantic / Static Shadowing & Reachability (FC1xx)
	{
		ID:              "FC101",
		Name:            "shadowed-rule",
		Category:        "semantics",
		DefaultSeverity: SeverityWarning,
		Description:     "A rule is completely shadowed by an earlier rule in the same tier with the same verdict.",
	},
	{
		ID:              "FC102",
		Name:            "unreachable-after-pass",
		Category:        "semantics",
		DefaultSeverity: SeverityWarning,
		Description:     "A rule is unreachable because an earlier pass rule in the same tier already diverts all matching traffic.",
	},
	{
		ID:              "FC103",
		Name:            "redundant-rule",
		Category:        "semantics",
		DefaultSeverity: SeverityInfo,
		Description:     "A trailing rule repeats the enclosing tier's default action with no intervening opposing rule.",
	},
	{
		ID:              "FC104",
		Name:            "conflicting-rule",
		Category:        "semantics",
		DefaultSeverity: SeverityError,
		Description:     "A rule is completely shadowed by an earlier rule in the same tier with an opposing verdict.",
	},
	{
		ID:              "FC105",
		Name:            "unreachable-tier",
		Category:        "semantics",
		DefaultSeverity: SeverityWarning,
		Description:     "A tier is unreachable because an earlier always-default tier terminates all traffic without any pass rule.",
	},

	// Security Best Practices (FC2xx)
	{
		ID:              "FC201",
		Name:            "unrestricted-cidr",
		Category:        "security",
		DefaultSeverity: SeverityWarning,
		Description:     "An accept rule explicitly allows traffic from or to 0.0.0.0/0 or ::/0.",
	},
	{
		ID:              "FC202",
		Name:            "unscoped-allow-all",
		Category:        "security",
		DefaultSeverity: SeverityWarning,
		Description:     "An accept rule has no match criteria restrictions and unconditionally allows all traffic matched by its policy.",
	},
	{
		ID:              "FC203",
		Name:            "sensitive-port-exposed",
		Category:        "security",
		DefaultSeverity: SeverityWarning,
		Description:     "An accept rule exposes a sensitive administrative or database port to public or unrestricted sources.",
	},
	{
		ID:              "FC204",
		Name:            "permissive-default-action",
		Category:        "security",
		DefaultSeverity: SeverityInfo,
		Description:     "The engine or an always-default tier fails open with default_action=accept.",
	},
	{
		ID:              "FC205",
		Name:            "overly-broad-port-range",
		Category:        "security",
		DefaultSeverity: SeverityWarning,
		Description:     "An accept rule allows an overly broad range of destination ports.",
	},

	// Inventory / Workload Context (FC3xx)
	{
		ID:              "FC301",
		Name:            "unmatched-policy-selector",
		Category:        "inventory",
		DefaultSeverity: SeverityWarning,
		Description:     "A policy selector matches zero workloads in the provided inventory.",
	},
	{
		ID:              "FC302",
		Name:            "unisolated-workload",
		Category:        "inventory",
		DefaultSeverity: SeverityWarning,
		Description:     "A workload in the inventory is not selected by any isolating policy and falls through to default accept.",
	},
}

var (
	ruleCatalogByID   = make(map[string]RuleMeta, len(builtinRuleCatalog))
	ruleCatalogByName = make(map[string]RuleMeta, len(builtinRuleCatalog))
	privateIPSet      *firecore.IPSet
	sensitivePorts    = map[uint16]string{
		22:    "SSH",
		23:    "Telnet",
		445:   "SMB",
		2379:  "etcd",
		3306:  "MySQL",
		3389:  "RDP",
		5432:  "PostgreSQL",
		6379:  "Redis",
		6443:  "Kubernetes API",
		9200:  "Elasticsearch",
		27017: "MongoDB",
	}
)

func init() {
	for _, m := range builtinRuleCatalog {
		ruleCatalogByID[m.ID] = m
		ruleCatalogByName[m.Name] = m
	}
	var err error
	privateIPSet, err = firecore.NewIPSet(firecore.IPSetConfig{
		Include: []string{
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"100.64.0.0/10",
			"fc00::/7",
			"fe80::/10",
			"::1/128",
		},
	})
	if err != nil {
		panic("firecore/lint: failed to compile privateIPSet: " + err.Error())
	}
}

// Linter analyzes compiled firecore Engines and produces structured lint Reports.
type Linter struct {
	opts      Options
	enabled   map[string]bool
	disabled  map[string]bool
	overrides map[string]Severity
	broadPort int
}

// New constructs a Linter with the provided Options.
func New(opts Options) *Linter {
	l := &Linter{
		opts:      opts,
		enabled:   make(map[string]bool),
		disabled:  make(map[string]bool),
		overrides: make(map[string]Severity),
		broadPort: opts.BroadPortThreshold,
	}
	if l.broadPort <= 0 {
		l.broadPort = defaultBroadPortThreshold
	}
	for _, r := range opts.EnableRules {
		if id := canonicalRuleID(r); id != "" {
			l.enabled[id] = true
		}
	}
	for _, r := range opts.DisableRules {
		if id := canonicalRuleID(r); id != "" {
			l.disabled[id] = true
		}
	}
	for k, sev := range opts.SeverityOverrides {
		if id := canonicalRuleID(k); id != "" {
			l.overrides[id] = sev
		}
	}
	return l
}

func canonicalRuleID(idOrName string) string {
	norm := strings.TrimSpace(idOrName)
	upper := strings.ToUpper(norm)
	if m, ok := ruleCatalogByID[upper]; ok {
		return m.ID
	}
	lower := strings.ToLower(norm)
	if m, ok := ruleCatalogByName[lower]; ok {
		return m.ID
	}
	return upper
}

// Analyze compiles cfg and runs all enabled lint checks.
func (l *Linter) AnalyzeConfig(cfg firecore.EngineConfig) (*Report, error) {
	eng, err := firecore.NewEngine(cfg)
	if err != nil {
		return nil, err
	}
	return l.Analyze(eng), nil
}

// Analyze runs all enabled lint checks against a compiled Engine.
func (l *Linter) Analyze(eng *firecore.Engine) *Report {
	rep := &Report{
		EngineName:  eng.Name(),
		Diagnostics: []Diagnostic{},
	}
	if eng == nil {
		return rep
	}

	ctx := &lintCtx{
		linter: engLinter{l: l, eng: eng, snap: eng.Sets()},
		rep:    rep,
	}

	ctx.checkSets()
	ctx.checkEngineAndTiers()
	ctx.checkInventory()

	// Sort deterministically for stable CI diffs and SARIF output.
	slices.SortStableFunc(rep.Diagnostics, func(a, b Diagnostic) int {
		if c := cmp.Compare(b.Severity.Rank(), a.Severity.Rank()); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Location.String(), b.Location.String()); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})

	for _, d := range rep.Diagnostics {
		rep.Summary.Total++
		switch d.Severity {
		case SeverityError:
			rep.Summary.Errors++
		case SeverityWarning:
			rep.Summary.Warnings++
		case SeverityInfo:
			rep.Summary.Infos++
		}
	}
	return rep
}

type engLinter struct {
	l    *Linter
	eng  *firecore.Engine
	snap *firecore.SetSnapshot
}

type lintCtx struct {
	linter engLinter
	rep    *Report
}

func (c *lintCtx) emit(ruleID string, loc Location, src *firecore.SourceRef, msg, remediation string, related ...RelatedLocation) {
	meta, ok := ruleCatalogByID[ruleID]
	if !ok {
		return
	}
	l := c.linter.l
	if len(l.enabled) > 0 && !l.enabled[ruleID] {
		return
	}
	if l.disabled[ruleID] {
		return
	}
	sev := meta.DefaultSeverity
	if ov, exists := l.overrides[ruleID]; exists {
		sev = ov
	}
	if l.opts.MinSeverity != "" && sev.Rank() < l.opts.MinSeverity.Rank() {
		return
	}
	c.rep.Diagnostics = append(c.rep.Diagnostics, Diagnostic{
		RuleID:      meta.ID,
		RuleName:    meta.Name,
		Category:    meta.Category,
		Severity:    sev,
		Message:     msg,
		Remediation: remediation,
		Location:    loc,
		Source:      src.Clone(),
		Related:     related,
	})
}

func (c *lintCtx) checkSets() {
	snap := c.linter.snap
	if snap == nil {
		return
	}

	usedIP := make(map[string]bool)
	usedPort := make(map[string]bool)
	usedIPPort := make(map[string]bool)
	usedIface := make(map[string]bool)

	for _, t := range c.linter.eng.Tiers() {
		for _, p := range t.Policies() {
			for _, r := range p.Rules() {
				cfg := r.Config()
				for _, ep := range []firecore.EndpointMatch{cfg.Src, cfg.Dst} {
					for _, n := range ep.IPSets {
						usedIP[n] = true
					}
					for _, n := range ep.NotIPSets {
						usedIP[n] = true
					}
					for _, n := range ep.PortSets {
						usedPort[n] = true
					}
					for _, n := range ep.NotPortSets {
						usedPort[n] = true
					}
					for _, n := range ep.IPPortSets {
						usedIPPort[n] = true
					}
					for _, n := range ep.NotIPPortSets {
						usedIPPort[n] = true
					}
					for _, n := range ep.IfaceSets {
						usedIface[n] = true
					}
					for _, n := range ep.NotIfaceSets {
						usedIface[n] = true
					}
				}
			}
		}
	}

	for _, name := range snap.IPSetNames() {
		s, _ := snap.IPSet(name)
		loc := Location{SetKind: "ip_set", SetName: name}
		if s.IsEmpty() {
			c.emit("FC002", loc, nil,
				fmt.Sprintf("ip_set %q resolves to an empty address set", name),
				"Add include CIDRs or ensure except CIDRs do not cover all included ranges.")
		}
		if !usedIP[name] {
			c.emit("FC001", loc, nil,
				fmt.Sprintf("ip_set %q is defined but never referenced by any rule", name),
				"Remove the unused ip_set or reference it from a policy rule.")
		}
	}
	for _, name := range snap.PortSetNames() {
		s, _ := snap.PortSet(name)
		loc := Location{SetKind: "port_set", SetName: name}
		if s.IsEmpty() {
			c.emit("FC002", loc, nil,
				fmt.Sprintf("port_set %q resolves to an empty port set", name),
				"Add one or more port entries or remove the empty port_set.")
		}
		if !usedPort[name] {
			c.emit("FC001", loc, nil,
				fmt.Sprintf("port_set %q is defined but never referenced by any rule", name),
				"Remove the unused port_set or reference it from a policy rule.")
		}
	}
	for _, name := range snap.IPPortSetNames() {
		s, _ := snap.IPPortSet(name)
		loc := Location{SetKind: "ip_port_set", SetName: name}
		if s.IsEmpty() {
			c.emit("FC002", loc, nil,
				fmt.Sprintf("ip_port_set %q resolves to an empty endpoint set", name),
				"Add ip:port or cidr,port members or remove the empty ip_port_set.")
		}
		if !usedIPPort[name] {
			c.emit("FC001", loc, nil,
				fmt.Sprintf("ip_port_set %q is defined but never referenced by any rule", name),
				"Remove the unused ip_port_set or reference it from a policy rule.")
		}
	}
	for _, name := range snap.IfaceSetNames() {
		s, _ := snap.IfaceSet(name)
		loc := Location{SetKind: "iface_set", SetName: name}
		if s.IsEmpty() {
			c.emit("FC002", loc, nil,
				fmt.Sprintf("iface_set %q resolves to an empty interface set", name),
				"Add interface names or remove the empty iface_set.")
		}
		if !usedIface[name] {
			c.emit("FC001", loc, nil,
				fmt.Sprintf("iface_set %q is defined but never referenced by any rule", name),
				"Remove the unused iface_set or reference it from a policy rule.")
		}
	}
}

type priorRule struct {
	policyName string
	ruleName   string
	action     firecore.Action
	domain     *ruleDomain
	source     *firecore.SourceRef
}

func (c *lintCtx) checkEngineAndTiers() {
	eng := c.linter.eng
	tiers := eng.Tiers()

	// FC204: permissive engine default
	if eng.DefaultAction() == firecore.Accept {
		c.emit("FC204", Location{Field: "default_action"}, nil,
			"engine default_action is \"accept\" (unselected or unmatched traffic fails open)",
			"Consider setting default_action to \"drop\" or ensuring all workloads are explicitly selected by isolating policies.")
	}

	// FC005: tied tier orders
	c.checkTiedFloatOrders(len(tiers), func(i int) (string, float64, Location, *firecore.SourceRef) {
		t := tiers[i]
		return tierLabel(t, i), t.Order(), Location{Tier: tierLabel(t, i), Field: "order"}, t.Source()
	}, "tier")

	var blockingTier *firecore.Tier
	var blockingTierIdx int

	for ti, t := range tiers {
		tName := tierLabel(t, ti)
		tLoc := Location{Tier: tName}

		// FC105: unreachable tier after an always-default terminal tier with no pass rules
		if blockingTier != nil {
			btName := tierLabel(blockingTier, blockingTierIdx)
			c.emit("FC105", tLoc, t.Source(),
				fmt.Sprintf("tier %q is unreachable because earlier tier %q applies default_action=%s on all traffic and contains no pass rules", tName, btName, blockingTier.DefaultAction()),
				"Add a pass rule in the earlier tier, change its apply_default_on to \"selected_only\", or reorder tiers.",
				RelatedLocation{
					Message:  fmt.Sprintf("blocking tier %q", btName),
					Location: Location{Tier: btName},
					Source:   blockingTier.Source(),
				})
		}

		// FC204: permissive always-mode tier default
		if t.ApplyDefaultOn() == firecore.DefaultAlways && t.DefaultAction() == firecore.Accept {
			c.emit("FC204", Location{Tier: tName, Field: "default_action"}, t.Source(),
				fmt.Sprintf("tier %q has apply_default_on=\"always\" with default_action=\"accept\" (fails open)", tName),
				"Use default_action=\"drop\" or apply_default_on=\"selected_only\" unless fail-open behavior is intentional.")
		}

		pols := t.Policies()
		if len(pols) == 0 && t.ApplyDefaultOn() == firecore.DefaultSelectedOnly {
			c.emit("FC004", tLoc, t.Source(),
				fmt.Sprintf("tier %q has no policies and apply_default_on=\"selected_only\", so its default action can never trigger", tName),
				"Add policies to the tier, remove it, or set apply_default_on=\"always\" if a catch-all tier was intended.")
		}

		// FC005: tied policy orders within tier
		c.checkTiedFloatOrders(len(pols), func(i int) (string, float64, Location, *firecore.SourceRef) {
			p := pols[i]
			pName := policyLabel(p, i)
			return pName, p.Order(), Location{Tier: tName, Policy: pName, Field: "order"}, p.Source()
		}, "policy")

		tierHasPass := false
		var prior []priorRule

		for pi, p := range pols {
			pName := policyLabel(p, pi)
			pLoc := Location{Tier: tName, Policy: pName}
			pSrc := firstSource(p.Source(), t.Source())

			// FC008: unsatisfiable policy selector
			policyDead := false
			if sel := p.Selector(); sel != nil && !sel.IsSatisfiable() {
				policyDead = true
				c.emit("FC008", Location{Tier: tName, Policy: pName, Field: "selector"}, pSrc,
					fmt.Sprintf("policy %q selector %q is unsatisfiable and can never match any endpoint", pName, sel.String()),
					"Fix contradictory label predicates in the policy selector.")
			}

			rules := p.Rules()
			// FC003: empty policy (skip valid K8s/Calico default-deny isolators!)
			if len(rules) == 0 {
				isIntentionalDefaultDeny := t.ApplyDefaultOn() == firecore.DefaultSelectedOnly &&
					(t.DefaultAction() == firecore.Drop || t.DefaultAction() == firecore.Accept)
				if !isIntentionalDefaultDeny {
					c.emit("FC003", pLoc, pSrc,
						fmt.Sprintf("policy %q contains no rules and has no isolation effect in tier %q", pName, tName),
						"Add rules to the policy or remove it.")
				}
				continue
			}

			// FC005: tied rule orders within policy
			c.checkTiedUintOrders(len(rules), func(i int) (string, uint64, Location, *firecore.SourceRef) {
				r := rules[i]
				rName := ruleLabel(r, i)
				return rName, r.Order(), Location{Tier: tName, Policy: pName, Rule: rName, Field: "order"}, firstSource(r.Source(), pSrc)
			}, "rule")

			for ri, r := range rules {
				rName := ruleLabel(r, ri)
				rLoc := Location{Tier: tName, Policy: pName, Rule: rName}
				rSrc := firstSource(r.Source(), pSrc)

				if r.Action() == firecore.Pass {
					tierHasPass = true
				}

				dom := buildRuleDomain(p, r, c.linter.snap)

				// Inline empty IPSet checks (FC002)
				c.checkInlineEmptySets(r, rLoc, rSrc)

				// Protocol/criteria mismatch (FC006)
				c.checkProtoCriteriaMismatch(r, dom, rLoc, rSrc)

				// Contradictory/dead rule criteria (FC007)
				if empty, reason := dom.isEmpty(); empty {
					c.emit("FC007", rLoc, rSrc,
						fmt.Sprintf("rule %q can never match any packet: %s", rName, reason),
						"Resolve the conflicting positive/negative match criteria or remove the dead rule.")
					continue
				}

				if policyDead {
					continue
				}

				// Static shadowing / conflict / pass-unreachability against prior rules in this tier
				shadowed := false
				for _, prev := range prior {
					if !prev.domain.subsumes(dom) {
						continue
					}
					rel := RelatedLocation{
						Message: fmt.Sprintf("subsumed by earlier %s rule %s/%s", prev.action, prev.policyName, prev.ruleName),
						Location: Location{
							Tier:   tName,
							Policy: prev.policyName,
							Rule:   prev.ruleName,
						},
						Source: prev.source.Clone(),
					}
					switch {
					case prev.action == firecore.Pass:
						c.emit("FC102", rLoc, rSrc,
							fmt.Sprintf("rule %q is unreachable because earlier pass rule %s/%s already diverts all matching traffic to the next tier", rName, prev.policyName, prev.ruleName),
							"Move this rule before the pass rule or narrow the pass rule's criteria.",
							rel)
					case r.Action() == firecore.Log:
						c.emit("FC101", rLoc, rSrc,
							fmt.Sprintf("log rule %q is shadowed by earlier terminal %s rule %s/%s", rName, prev.action, prev.policyName, prev.ruleName),
							"Place log rules before terminal accept/drop rules.",
							rel)
					case prev.action == r.Action():
						c.emit("FC101", rLoc, rSrc,
							fmt.Sprintf("rule %q (%s) is completely shadowed by earlier rule %s/%s (%s)", rName, r.Action(), prev.policyName, prev.ruleName, prev.action),
							"Remove the redundant rule or narrow the earlier rule.",
							rel)
					default:
						c.emit("FC104", rLoc, rSrc,
							fmt.Sprintf("rule %q (%s) conflicts with and is completely shadowed by earlier rule %s/%s (%s)", rName, r.Action(), prev.policyName, prev.ruleName, prev.action),
							"Reorder the more specific rule ahead of the broader rule, or narrow the earlier rule.",
							rel)
					}
					shadowed = true
					break
				}

				// FC103: trailing redundant rule repeating tier default when no subsequent rule in the tier can oppose it
				if !shadowed && (r.Action() == firecore.Accept || r.Action() == firecore.Drop) &&
					t.DefaultAction() == r.Action() &&
					(t.ApplyDefaultOn() == firecore.DefaultAlways || t.ApplyDefaultOn() == firecore.DefaultSelectedOnly) &&
					isLastEffectiveActionInTier(pols, pi, ri, r.Action()) {
					c.emit("FC103", rLoc, rSrc,
						fmt.Sprintf("rule %q (%s) is redundant with tier %q default_action=%s", rName, r.Action(), tName, t.DefaultAction()),
						"Remove the redundant trailing rule if relying on the tier default action is preferred.")
				}

				// Security checks on Accept rules (FC201, FC202, FC203, FC205)
				if r.Action() == firecore.Accept {
					c.checkSecurityAcceptRule(tName, pName, rName, p, r, dom, rLoc, rSrc)
				}

				if r.Action() != firecore.Log {
					prior = append(prior, priorRule{
						policyName: pName,
						ruleName:   rName,
						action:     r.Action(),
						domain:     dom,
						source:     rSrc,
					})
				}
			}
		}

		if blockingTier == nil &&
			t.ApplyDefaultOn() == firecore.DefaultAlways &&
			(t.DefaultAction() == firecore.Accept || t.DefaultAction() == firecore.Drop) &&
			!tierHasPass {
			blockingTier = t
			blockingTierIdx = ti
		}
	}
}

func isLastEffectiveActionInTier(pols []*firecore.Policy, pi, ri int, action firecore.Action) bool {
	// Check remaining rules in the same policy.
	for _, r := range pols[pi].Rules()[ri+1:] {
		if r.Action() != action {
			return false
		}
	}
	// Check later policies in the same tier that could overlap direction/selector.
	curPol := pols[pi]
	for _, later := range pols[pi+1:] {
		if curPol.Direction() != firecore.DirectionAny && later.Direction() != firecore.DirectionAny && curPol.Direction() != later.Direction() {
			continue
		}
		if !curPol.Selector().Overlaps(later.Selector()) {
			continue
		}
		for _, r := range later.Rules() {
			if r.Action() != action {
				return false
			}
		}
	}
	return true
}

func (c *lintCtx) checkInlineEmptySets(r *firecore.Rule, loc Location, src *firecore.SourceRef) {
	srcView := r.Src()
	dstView := r.Dst()
	if s := srcView.InlineIPSet(); s != nil && s.IsEmpty() {
		c.emit("FC002", withField(loc, "src.nets"), src,
			fmt.Sprintf("rule %q inline src.nets/except_nets resolves to an empty address set", loc.Rule),
			"Ensure src.except_nets does not completely exclude src.nets.")
	}
	if s := dstView.InlineIPSet(); s != nil && s.IsEmpty() {
		c.emit("FC002", withField(loc, "dst.nets"), src,
			fmt.Sprintf("rule %q inline dst.nets/except_nets resolves to an empty address set", loc.Rule),
			"Ensure dst.except_nets does not completely exclude dst.nets.")
	}
}

func (c *lintCtx) checkProtoCriteriaMismatch(r *firecore.Rule, dom *ruleDomain, loc Location, src *firecore.SourceRef) {
	cfg := r.Config()
	// Port-bearing protocols: TCP (6), UDP (17), DCCP (33), SCTP (132), UDPLite (136)
	var portProtos bitSet256
	for _, p := range []firecore.Proto{firecore.ProtoTCP, firecore.ProtoUDP, 33, 132, 136} {
		portProtos.set(uint8(p))
	}

	hasPosPorts := len(cfg.Src.Ports) > 0 || len(cfg.Src.PortSets) > 0 ||
		len(cfg.Dst.Ports) > 0 || len(cfg.Dst.PortSets) > 0

	if hasPosPorts {
		if dom.protosSet && dom.protos.intersect(portProtos).isEmpty() {
			c.emit("FC006", withField(loc, "protos"), src,
				fmt.Sprintf("rule %q specifies port matchers but its protocol constraint excludes all port-bearing protocols (TCP/UDP/SCTP)", loc.Rule),
				"Restrict protos to TCP/UDP/SCTP or remove the port matcher.")
		} else if !dom.protosSet {
			c.emit("FC006", withField(loc, "protos"), src,
				fmt.Sprintf("rule %q specifies port matchers without restricting protos (applies to any protocol with ports)", loc.Rule),
				"Explicitly set protos (e.g. [\"tcp\"] or [\"udp\"]) when matching ports.")
		}
		// Warn on port 0 in inline ports (port 0 is treated as bare/portless endpoint)
		for _, pr := range append(slices.Clone(cfg.Src.Ports), cfg.Dst.Ports...) {
			if pr.Start == 0 {
				c.emit("FC006", withField(loc, "ports"), src,
					fmt.Sprintf("rule %q includes port 0 in port range %s; bare IP endpoints have port 0 and never match positive port criteria", loc.Rule, pr.String()),
					"Use port ranges starting at 1 (e.g. 1-65535).")
				break
			}
		}
	}

	if len(cfg.TCPFlags) > 0 || len(cfg.NotTCPFlags) > 0 {
		if !dom.protos.has(uint8(firecore.ProtoTCP)) {
			c.emit("FC006", withField(loc, "tcp_flags"), src,
				fmt.Sprintf("rule %q matches tcp_flags but excludes TCP protocol", loc.Rule),
				"Include \"tcp\" in protos or remove tcp_flags.")
		} else if !dom.protosSet {
			c.emit("FC006", withField(loc, "tcp_flags"), src,
				fmt.Sprintf("rule %q matches tcp_flags without restricting protos to \"tcp\"", loc.Rule),
				"Set protos: [\"tcp\"] for clarity.")
		}
	}

	if len(cfg.ICMPTypes) > 0 || len(cfg.NotICMPTypes) > 0 || len(cfg.ICMPCodes) > 0 || len(cfg.NotICMPCodes) > 0 {
		hasICMP := dom.protos.has(uint8(firecore.ProtoICMP)) || dom.protos.has(uint8(firecore.ProtoICMPv6))
		if !hasICMP {
			c.emit("FC006", withField(loc, "icmp_types"), src,
				fmt.Sprintf("rule %q matches ICMP type/code but excludes ICMP and ICMPv6", loc.Rule),
				"Include \"icmp\" or \"icmpv6\" in protos or remove ICMP criteria.")
		} else if !dom.protosSet {
			c.emit("FC006", withField(loc, "icmp_types"), src,
				fmt.Sprintf("rule %q matches ICMP type/code without restricting protos to \"icmp\" or \"icmpv6\"", loc.Rule),
				"Set protos to [\"icmp\"] or [\"icmpv6\"].")
		}
	}
}

func (c *lintCtx) checkSecurityAcceptRule(
	tName, pName, rName string,
	p *firecore.Policy,
	r *firecore.Rule,
	dom *ruleDomain,
	loc Location,
	src *firecore.SourceRef,
) {
	// FC202: completely unscoped allow-all rule
	if dom.isUnconstrained() {
		c.emit("FC202", loc, src,
			fmt.Sprintf("accept rule %q has no traffic restrictions (allows all traffic selected by policy %q)", rName, pName),
			"Scope the accept rule by source/destination CIDR, label selector, protocol, or destination ports.")
	}

	// FC201: explicit unrestricted 0.0.0.0/0 or ::/0 CIDR
	if dom.srcIPSet && (dom.srcIP.CoversAllV4() || dom.srcIP.CoversAllV6()) {
		c.emit("FC201", withField(loc, "src"), src,
			fmt.Sprintf("accept rule %q allows unrestricted source address space (%s)", rName, describeUniversal(dom.srcIP)),
			"Restrict src to specific CIDRs, ip_sets, or label selectors.")
	}
	if dom.dstIPSet && (dom.dstIP.CoversAllV4() || dom.dstIP.CoversAllV6()) {
		c.emit("FC201", withField(loc, "dst"), src,
			fmt.Sprintf("accept rule %q allows unrestricted destination address space (%s)", rName, describeUniversal(dom.dstIP)),
			"Restrict dst to specific CIDRs, ip_sets, or label selectors.")
	}

	// FC205: overly broad destination port range
	if dom.dstPortSet && dom.dstPort.Count() >= c.linter.l.broadPort {
		c.emit("FC205", withField(loc, "dst.ports"), src,
			fmt.Sprintf("accept rule %q opens %d destination ports (threshold: %d)", rName, dom.dstPort.Count(), c.linter.l.broadPort),
			"Narrow destination ports to only the specific service ports required.")
	}

	// FC203: sensitive port exposed to public/unrestricted sources
	if p.Direction() != firecore.DirectionEgress && isPublicOrUnrestrictedSource(dom) {
		var exposed []string
		// Only flag when destination ports are explicitly constrained (avoid double-spamming with FC202) or
		// when src is explicitly public/0.0.0.0/0.
		if dom.dstPortSet && !dom.dstPort.IsAll() {
			for _, port := range slices.Sorted(maps.Keys(sensitivePorts)) {
				if dom.dstPort.Match(port) {
					exposed = append(exposed, fmt.Sprintf("%d/%s", port, sensitivePorts[port]))
				}
			}
		} else if dom.dstIPPortHasPos && dom.dstIPPortPos != nil {
			for _, m := range dom.dstIPPortPos.Members() {
				for _, port := range slices.Sorted(maps.Keys(sensitivePorts)) {
					if m.Ports.Contains(port) {
						label := fmt.Sprintf("%d/%s", port, sensitivePorts[port])
						if !slices.Contains(exposed, label) {
							exposed = append(exposed, label)
						}
					}
				}
			}
		}
		if len(exposed) > 0 {
			c.emit("FC203", withField(loc, "dst.ports"), src,
				fmt.Sprintf("accept rule %q exposes sensitive port(s) [%s] to public or unrestricted sources", rName, strings.Join(exposed, ", ")),
				"Restrict src to trusted private CIDRs, bastion/admin label selectors, or VPN endpoints.")
		}
	}
}

func isPublicOrUnrestrictedSource(dom *ruleDomain) bool {
	// If src is restricted by a non-tautology label selector (e.g., cluster-internal pod selector),
	// treat it as scoped rather than public internet.
	if dom.srcSelSet && !dom.srcSel.IsTautology() {
		return false
	}
	if !dom.srcIPSet {
		return true
	}
	return !dom.srcIP.Difference(privateIPSet).IsEmpty()
}

func describeUniversal(s *firecore.IPSet) string {
	switch {
	case s.CoversAllV4() && s.CoversAllV6():
		return "0.0.0.0/0 and ::/0"
	case s.CoversAllV4():
		return "0.0.0.0/0"
	default:
		return "::/0"
	}
}

func (c *lintCtx) checkInventory() {
	inv := c.linter.l.opts.Inventory
	if inv == nil {
		return
	}

	tiers := c.linter.eng.Tiers()
	workloads := inv.Workloads
	workloadLabels := make([]firecore.MapLabels, len(workloads))
	for i, w := range workloads {
		workloadLabels[i] = w.EffectiveLabels()
	}

	// FC301: policy selector matches zero workloads
	for ti, t := range tiers {
		tName := tierLabel(t, ti)
		for pi, p := range t.Policies() {
			sel := p.Selector()
			if sel == nil || !sel.IsSatisfiable() {
				continue
			}
			matched := false
			for _, lbl := range workloadLabels {
				if sel.Match(lbl) {
					matched = true
					break
				}
			}
			if !matched {
				pName := policyLabel(p, pi)
				c.emit("FC301", Location{Tier: tName, Policy: pName, Field: "selector"}, firstSource(p.Source(), t.Source()),
					fmt.Sprintf("policy %q selector %q matches 0 of %d workloads in inventory", pName, sel.String(), len(workloads)),
					"Verify label keys/values and namespace match your target workloads.")
			}
		}
	}

	// FC302: unisolated workloads when engine fails open with default_action=accept
	if c.linter.eng.DefaultAction() != firecore.Accept {
		return
	}
	for wi, w := range workloads {
		lbl := workloadLabels[wi]
		ingressIsolated := false
		egressIsolated := false

		for _, t := range tiers {
			if t.ApplyDefaultOn() == firecore.DefaultAlways && t.DefaultAction() == firecore.Drop {
				ingressIsolated = true
				egressIsolated = true
				break
			}
			if t.DefaultAction() != firecore.Drop {
				continue
			}
			for _, p := range t.Policies() {
				if p.Selector() != nil && !p.Selector().Match(lbl) {
					continue
				}
				switch p.Direction() {
				case firecore.DirectionAny:
					ingressIsolated = true
					egressIsolated = true
				case firecore.DirectionIngress:
					ingressIsolated = true
				case firecore.DirectionEgress:
					egressIsolated = true
				}
			}
		}

		wName := w.Name
		if w.Namespace != "" {
			wName = w.Namespace + "/" + w.Name
		}
		if !ingressIsolated {
			c.emit("FC302", Location{Field: "workload:" + wName + ":ingress"}, nil,
				fmt.Sprintf("workload %q is not isolated for ingress traffic (falls through to engine default accept)", wName),
				"Add a default-deny ingress policy selecting this workload or its namespace.")
		}
		if !egressIsolated {
			c.emit("FC302", Location{Field: "workload:" + wName + ":egress"}, nil,
				fmt.Sprintf("workload %q is not isolated for egress traffic (falls through to engine default accept)", wName),
				"Add a default-deny egress policy selecting this workload or its namespace.")
		}
	}
}

func (c *lintCtx) checkTiedFloatOrders(n int, get func(i int) (string, float64, Location, *firecore.SourceRef), kind string) {
	if n < 2 {
		return
	}
	hasZero := false
	hasNonZero := false
	byOrder := make(map[float64][]int)
	for i := range n {
		_, ord, _, _ := get(i)
		if ord == 0 {
			hasZero = true
		} else {
			hasNonZero = true
		}
		byOrder[ord] = append(byOrder[ord], i)
	}
	for ord, idxs := range byOrder {
		if len(idxs) < 2 {
			continue
		}
		if ord == 0 && !hasNonZero {
			// All siblings omit order (standard sequential order); do not warn.
			continue
		}
		firstName, _, firstLoc, firstSrc := get(idxs[0])
		for _, idx := range idxs[1:] {
			name, _, loc, src := get(idx)
			c.emit("FC005", loc, src,
				fmt.Sprintf("%s %q has the same order (%g) as earlier %s %q; evaluation priority depends on input order", kind, name, ord, kind, firstName),
				fmt.Sprintf("Assign distinct explicit order values to %ss.", kind),
				RelatedLocation{
					Message:  fmt.Sprintf("earlier %s with same order", kind),
					Location: firstLoc,
					Source:   firstSrc.Clone(),
				})
		}
	}
	_ = hasZero
}

func (c *lintCtx) checkTiedUintOrders(n int, get func(i int) (string, uint64, Location, *firecore.SourceRef), kind string) {
	if n < 2 {
		return
	}
	hasNonZero := false
	byOrder := make(map[uint64][]int)
	for i := range n {
		_, ord, _, _ := get(i)
		if ord != 0 {
			hasNonZero = true
		}
		byOrder[ord] = append(byOrder[ord], i)
	}
	if !hasNonZero {
		return
	}
	for ord, idxs := range byOrder {
		if len(idxs) < 2 {
			continue
		}
		firstName, _, firstLoc, firstSrc := get(idxs[0])
		for _, idx := range idxs[1:] {
			name, _, loc, src := get(idx)
			c.emit("FC005", loc, src,
				fmt.Sprintf("%s %q has the same order (%d) as earlier %s %q; evaluation priority depends on input order", kind, name, ord, kind, firstName),
				fmt.Sprintf("Assign distinct explicit order values to %ss.", kind),
				RelatedLocation{
					Message:  fmt.Sprintf("earlier %s with same order", kind),
					Location: firstLoc,
					Source:   firstSrc.Clone(),
				})
		}
	}
}

func tierLabel(t *firecore.Tier, idx int) string {
	if t.Name() != "" {
		return t.Name()
	}
	return fmt.Sprintf("#%d", idx)
}

func policyLabel(p *firecore.Policy, idx int) string {
	if p.Name() != "" {
		return p.Name()
	}
	return fmt.Sprintf("#%d", idx)
}

func ruleLabel(r *firecore.Rule, idx int) string {
	if r.Name() != "" {
		return r.Name()
	}
	return fmt.Sprintf("#%d", idx)
}

func withField(loc Location, field string) Location {
	loc.Field = field
	return loc
}

func firstSource(refs ...*firecore.SourceRef) *firecore.SourceRef {
	for _, r := range refs {
		if r != nil {
			return r
		}
	}
	return nil
}
