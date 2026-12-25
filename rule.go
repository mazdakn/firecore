package firecore

import (
	"fmt"
	"regexp"
	"sync/atomic"
)

// CriterionResult describes whether an individual rule criterion passed or
// failed during detailed trace evaluation.
type CriterionResult struct {
	Field   string `json:"field"`
	Matched bool   `json:"matched"`
}

type ruleCriteriaInput struct {
	protos    []Proto
	states    []FlowState
	dirs      []FlowDirection
	ipFlags   []IPFlags
	tcpFlags  []TCPFlags
	icmpTypes []uint8
	icmpCodes []uint8
	meta      map[string]any
	flowMeta  map[string]any
}

type ruleCriteria struct {
	protos    *byteSet[Proto]
	states    uint8
	dirs      uint8
	ipFlags   flagSet[IPFlags]
	tcpFlags  flagSet[TCPFlags]
	icmpTypes *byteSet[uint8]
	icmpCodes *byteSet[uint8]
	meta      metaMatcher
	flowMeta  metaMatcher
}

func compileRuleCriteria(in ruleCriteriaInput) (ruleCriteria, error) {
	var (
		c   ruleCriteria
		err error
	)
	c.protos = newByteSet(in.protos)
	if c.states, err = buildBitmask("flow state", in.states, FlowStateClosed); err != nil {
		return ruleCriteria{}, err
	}
	if c.dirs, err = buildBitmask("flow direction", in.dirs, FlowDirReverse); err != nil {
		return ruleCriteria{}, err
	}
	c.ipFlags = newFlagSet(in.ipFlags)
	c.tcpFlags = newFlagSet(in.tcpFlags)
	c.icmpTypes = newByteSet(in.icmpTypes)
	c.icmpCodes = newByteSet(in.icmpCodes)
	if c.meta, err = newMetaMatcher(in.meta); err != nil {
		return ruleCriteria{}, err
	}
	if c.flowMeta, err = newMetaMatcher(in.flowMeta); err != nil {
		return ruleCriteria{}, err
	}
	return c, nil
}

func (c *ruleCriteria) match(pkt *Packet, negate bool) bool {
	if c.protos != nil && c.protos.match(pkt.Proto) == negate {
		return false
	}
	if c.states != 0 {
		matched := pkt.HasFlow && (c.states&(1<<uint(pkt.FlowState))) != 0
		if matched == negate {
			return false
		}
	}
	if c.dirs != 0 {
		matched := pkt.HasFlow && (c.dirs&(1<<uint(pkt.FlowDirection))) != 0
		if matched == negate {
			return false
		}
	}
	if c.ipFlags != nil {
		matched := pkt.HasIP && c.ipFlags.match(pkt.IPFlags)
		if matched == negate {
			return false
		}
	}
	if c.tcpFlags != nil {
		matched := pkt.HasTCP && c.tcpFlags.match(pkt.TCPFlags)
		if matched == negate {
			return false
		}
	}
	if c.icmpTypes != nil {
		matched := pkt.HasICMP && c.icmpTypes.match(pkt.ICMPType)
		if matched == negate {
			return false
		}
	}
	if c.icmpCodes != nil {
		matched := pkt.HasICMP && c.icmpCodes.match(pkt.ICMPCode)
		if matched == negate {
			return false
		}
	}
	if !c.meta.matchPacket(pkt.Meta, negate) {
		return false
	}
	if !c.flowMeta.matchFlow(pkt.FlowMeta, negate) {
		return false
	}
	return true
}

func (c *ruleCriteria) matchDetailed(pkt *Packet, negate bool, out *[]CriterionResult) bool {
	allOK := true
	prefix := ""
	if negate {
		prefix = "not_"
	}
	record := func(field string, ok bool) {
		*out = append(*out, CriterionResult{Field: prefix + field, Matched: ok})
		if !ok {
			allOK = false
		}
	}
	if c.protos != nil {
		record("protos", c.protos.match(pkt.Proto) != negate)
	}
	if c.states != 0 {
		matched := pkt.HasFlow && (c.states&(1<<uint(pkt.FlowState))) != 0
		record("states", matched != negate)
	}
	if c.dirs != 0 {
		matched := pkt.HasFlow && (c.dirs&(1<<uint(pkt.FlowDirection))) != 0
		record("directions", matched != negate)
	}
	if c.ipFlags != nil {
		matched := pkt.HasIP && c.ipFlags.match(pkt.IPFlags)
		record("ip_flags", matched != negate)
	}
	if c.tcpFlags != nil {
		matched := pkt.HasTCP && c.tcpFlags.match(pkt.TCPFlags)
		record("tcp_flags", matched != negate)
	}
	if c.icmpTypes != nil {
		matched := pkt.HasICMP && c.icmpTypes.match(pkt.ICMPType)
		record("icmp_types", matched != negate)
	}
	if c.icmpCodes != nil {
		matched := pkt.HasICMP && c.icmpCodes.match(pkt.ICMPCode)
		record("icmp_codes", matched != negate)
	}
	if len(c.meta) > 0 {
		record("meta", c.meta.matchPacket(pkt.Meta, negate))
	}
	if len(c.flowMeta) > 0 {
		record("flow_meta", c.flowMeta.matchFlow(pkt.FlowMeta, negate))
	}
	return allOK
}

// Rule is an immutable, compiled firewall matching rule safe for concurrent
// lock-free evaluation.
type Rule struct {
	name   string
	order  uint64
	action Action
	source *SourceRef

	src *compiledEndpoint
	dst *compiledEndpoint
	pos ruleCriteria
	neg ruleCriteria

	ipFragment *bool
	payload    *regexp.Regexp
	cfg        RuleConfig

	packetCount atomic.Uint64
	byteCount   atomic.Uint64
}

// NewRule compiles a standalone Rule without named set references. Undecided
// actions are permitted on standalone rules (for use as match predicates).
func NewRule(cfg RuleConfig) (*Rule, error) {
	return compileRule(cfg, nil, false)
}

func compileRule(cfg RuleConfig, snap *SetSnapshot, requireAction bool) (*Rule, error) {
	if requireAction || cfg.Action != Undecided {
		if err := cfg.Action.ValidateRule(); err != nil {
			return nil, err
		}
	}

	r := &Rule{
		name:   cfg.Name,
		order:  cfg.Order,
		action: cfg.Action,
		source: cfg.Source.Clone(),
		cfg:    cloneRuleConfig(cfg),
	}

	if cfg.IPFragment != nil {
		v := *cfg.IPFragment
		r.ipFragment = &v
	}

	if cfg.Payload != "" {
		re, err := regexp.Compile(cfg.Payload)
		if err != nil {
			return nil, fmt.Errorf("invalid payload regex %q: %w", cfg.Payload, err)
		}
		r.payload = re
	}

	var err error
	if r.src, err = compileEndpoint(cfg.Src, snap); err != nil {
		return nil, fmt.Errorf("src: %w", err)
	}
	if r.dst, err = compileEndpoint(cfg.Dst, snap); err != nil {
		return nil, fmt.Errorf("dst: %w", err)
	}

	if r.pos, err = compileRuleCriteria(ruleCriteriaInput{
		protos:    cfg.Protos,
		states:    cfg.States,
		dirs:      cfg.Directions,
		ipFlags:   cfg.IPFlags,
		tcpFlags:  cfg.TCPFlags,
		icmpTypes: cfg.ICMPTypes,
		icmpCodes: cfg.ICMPCodes,
		meta:      cfg.Meta,
		flowMeta:  cfg.FlowMeta,
	}); err != nil {
		return nil, err
	}

	if r.neg, err = compileRuleCriteria(ruleCriteriaInput{
		protos:    cfg.NotProtos,
		states:    cfg.NotStates,
		dirs:      cfg.NotDirections,
		ipFlags:   cfg.NotIPFlags,
		tcpFlags:  cfg.NotTCPFlags,
		icmpTypes: cfg.NotICMPTypes,
		icmpCodes: cfg.NotICMPCodes,
		meta:      cfg.NotMeta,
		flowMeta:  cfg.NotFlowMeta,
	}); err != nil {
		return nil, err
	}

	return r, nil
}

// Name returns the rule's optional identifier.
func (r *Rule) Name() string { return r.name }

// Order returns the rule's ascending evaluation priority.
func (r *Rule) Order() uint64 { return r.order }

// Action returns the rule's action.
func (r *Rule) Action() Action { return r.action }

// Source returns a copy of the rule's optional provenance reference.
func (r *Rule) Source() *SourceRef { return r.source.Clone() }

// PacketCount returns the atomic count of packets matched by this rule.
func (r *Rule) PacketCount() uint64 { return r.packetCount.Load() }

// ByteCount returns the atomic sum of Packet.Size matched by this rule.
func (r *Rule) ByteCount() uint64 { return r.byteCount.Load() }

// Match evaluates the standalone rule against pkt and increments match counters
// when matched.
func (r *Rule) Match(pkt *Packet) bool {
	if pkt == nil {
		return false
	}
	return r.match(pkt, nil, false)
}

// MatchWithSets evaluates the rule against pkt using snap for named set lookups
// and increments match counters when matched.
func (r *Rule) MatchWithSets(pkt *Packet, snap *SetSnapshot) bool {
	if pkt == nil {
		return false
	}
	return r.match(pkt, snap, false)
}

// MatchDryRun evaluates the rule against pkt without modifying match counters.
func (r *Rule) MatchDryRun(pkt *Packet, snap *SetSnapshot) bool {
	if pkt == nil {
		return false
	}
	return r.match(pkt, snap, true)
}

func (r *Rule) match(pkt *Packet, snap *SetSnapshot, dryRun bool) bool {
	if !r.pos.match(pkt, false) || !r.neg.match(pkt, true) {
		return false
	}
	if r.src != nil && !r.src.match(pkt.Src, pkt.IngressIface, pkt.SrcLabels, snap) {
		return false
	}
	if r.dst != nil && !r.dst.match(pkt.Dst, pkt.EgressIface, pkt.DstLabels, snap) {
		return false
	}
	if r.ipFragment != nil && pkt.IPFragment != *r.ipFragment {
		return false
	}
	if r.payload != nil && !r.payload.Match(pkt.Payload) {
		return false
	}
	if !dryRun {
		r.packetCount.Add(1)
		r.byteCount.Add(uint64(pkt.Size))
	}
	return true
}

func (r *Rule) matchDetailed(pkt *Packet, snap *SetSnapshot, dryRun bool) (bool, []CriterionResult) {
	var reasons []CriterionResult
	ok := r.pos.matchDetailed(pkt, false, &reasons)
	if !r.neg.matchDetailed(pkt, true, &reasons) {
		ok = false
	}
	if r.src != nil && !r.src.matchDetailed("src", pkt.Src, pkt.IngressIface, pkt.SrcLabels, snap, &reasons) {
		ok = false
	}
	if r.dst != nil && !r.dst.matchDetailed("dst", pkt.Dst, pkt.EgressIface, pkt.DstLabels, snap, &reasons) {
		ok = false
	}
	if r.ipFragment != nil {
		m := pkt.IPFragment == *r.ipFragment
		reasons = append(reasons, CriterionResult{Field: "ip_fragment", Matched: m})
		if !m {
			ok = false
		}
	}
	if r.payload != nil {
		m := r.payload.Match(pkt.Payload)
		reasons = append(reasons, CriterionResult{Field: "payload", Matched: m})
		if !m {
			ok = false
		}
	}
	if ok && !dryRun {
		r.packetCount.Add(1)
		r.byteCount.Add(uint64(pkt.Size))
	}
	return ok, reasons
}
