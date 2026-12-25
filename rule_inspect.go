package firecore

import (
	"slices"

	"github.com/mazdakn/firecore/selector"
)

// EndpointView provides read-only access to the compiled matchers of a Rule's
// source or destination endpoint for static analysis and linting.
type EndpointView struct {
	ep  *compiledEndpoint
	cfg EndpointMatch
}

// IsEmpty reports whether no match criteria are configured on this endpoint.
func (v EndpointView) IsEmpty() bool {
	return v.ep == nil
}

// Config returns a deep copy of the original EndpointMatch configuration.
func (v EndpointView) Config() EndpointMatch {
	return cloneEndpointMatch(v.cfg)
}

// InlineIPSet returns the compiled inline positive IPSet (from nets/except_nets), or nil.
func (v EndpointView) InlineIPSet() *IPSet {
	if v.ep == nil || v.ep.pos == nil {
		return nil
	}
	return v.ep.pos.ips
}

// InlineNotIPSet returns the compiled inline negated IPSet (from not_nets), or nil.
func (v EndpointView) InlineNotIPSet() *IPSet {
	if v.ep == nil || v.ep.neg == nil {
		return nil
	}
	return v.ep.neg.ips
}

// InlinePortSet returns the compiled inline positive PortSet, or nil.
func (v EndpointView) InlinePortSet() *PortSet {
	if v.ep == nil || v.ep.pos == nil {
		return nil
	}
	return v.ep.pos.ports
}

// InlineNotPortSet returns the compiled inline negated PortSet, or nil.
func (v EndpointView) InlineNotPortSet() *PortSet {
	if v.ep == nil || v.ep.neg == nil {
		return nil
	}
	return v.ep.neg.ports
}

// InlineIPPortSet returns the compiled inline positive IPPortSet, or nil.
func (v EndpointView) InlineIPPortSet() *IPPortSet {
	if v.ep == nil || v.ep.pos == nil {
		return nil
	}
	return v.ep.pos.ipPorts
}

// InlineNotIPPortSet returns the compiled inline negated IPPortSet, or nil.
func (v EndpointView) InlineNotIPPortSet() *IPPortSet {
	if v.ep == nil || v.ep.neg == nil {
		return nil
	}
	return v.ep.neg.ipPorts
}

// InlineIfaceSet returns the compiled inline positive IfaceSet, or nil.
func (v EndpointView) InlineIfaceSet() *IfaceSet {
	if v.ep == nil || v.ep.pos == nil {
		return nil
	}
	return v.ep.pos.ifaces
}

// InlineNotIfaceSet returns the compiled inline negated IfaceSet, or nil.
func (v EndpointView) InlineNotIfaceSet() *IfaceSet {
	if v.ep == nil || v.ep.neg == nil {
		return nil
	}
	return v.ep.neg.ifaces
}

// Selector returns the compiled positive label selector, or nil.
func (v EndpointView) Selector() *selector.Selector {
	if v.ep == nil || v.ep.pos == nil {
		return nil
	}
	return v.ep.pos.sel
}

// NotSelector returns the compiled negated label selector, or nil.
func (v EndpointView) NotSelector() *selector.Selector {
	if v.ep == nil || v.ep.neg == nil {
		return nil
	}
	return v.ep.neg.sel
}

// EffectiveSelector combines Selector and NotSelector into a single Selector.
// The boolean reports whether any selector constraint is present.
func (v EndpointView) EffectiveSelector() (*selector.Selector, bool) {
	pos := v.Selector()
	neg := v.NotSelector()
	switch {
	case pos == nil && neg == nil:
		return nil, false
	case pos != nil && neg == nil:
		return pos, true
	case pos == nil && neg != nil:
		return selector.Not(neg), true
	default:
		return selector.And(pos, selector.Not(neg)), true
	}
}

// EffectiveIPSet computes the exact effective IPSet matched by this endpoint
// given snap, combining inline nets/except_nets, ip_sets, not_nets, and
// not_ip_sets with full runtime parity. The boolean reports whether any IP
// constraint is present on this endpoint.
func (v EndpointView) EffectiveIPSet(snap *SetSnapshot) (*IPSet, bool) {
	if v.ep == nil {
		return AllIPs(), false
	}
	hasPos := v.ep.pos != nil && (v.ep.pos.ips != nil || len(v.ep.pos.ipSetIDs) > 0)
	hasNeg := v.ep.neg != nil && (v.ep.neg.ips != nil || len(v.ep.neg.ipSetIDs) > 0)
	if !hasPos && !hasNeg {
		return AllIPs(), false
	}

	eff := AllIPs()
	if v.ep.pos != nil {
		if v.ep.pos.ips != nil {
			eff = eff.Intersect(v.ep.pos.ips)
		}
		if len(v.ep.pos.ipSetIDs) > 0 {
			union := &IPSet{}
			for _, id := range v.ep.pos.ipSetIDs {
				if snap != nil && int(id) < len(snap.ipSets) {
					union = union.Union(snap.ipSets[id])
				}
			}
			eff = eff.Intersect(union)
		}
	}
	if v.ep.neg != nil {
		if v.ep.neg.ips != nil {
			eff = eff.Difference(v.ep.neg.ips)
		}
		for _, id := range v.ep.neg.ipSetIDs {
			if snap != nil && int(id) < len(snap.ipSets) {
				eff = eff.Difference(snap.ipSets[id])
			}
		}
	}
	return eff, true
}

// EffectivePortSet computes the exact effective PortSet matched by this
// endpoint given snap, combining inline ports, port_sets, not_ports, and
// not_port_sets. Positive port constraints only match active ports (1-65535)
// since bare IPs have port 0. The boolean reports whether any port constraint
// is present.
func (v EndpointView) EffectivePortSet(snap *SetSnapshot) (*PortSet, bool) {
	if v.ep == nil {
		return AllPorts(), false
	}
	hasPos := v.ep.pos != nil && (v.ep.pos.ports != nil || len(v.ep.pos.portSetIDs) > 0)
	hasNeg := v.ep.neg != nil && (v.ep.neg.ports != nil || len(v.ep.neg.portSetIDs) > 0)
	if !hasPos && !hasNeg {
		return AllPorts(), false
	}

	eff := AllPorts()
	nonZero := AllNonZeroPorts()
	if v.ep.pos != nil {
		if v.ep.pos.ports != nil {
			eff = eff.Intersect(v.ep.pos.ports.Intersect(nonZero))
		}
		if len(v.ep.pos.portSetIDs) > 0 {
			union := &PortSet{}
			for _, id := range v.ep.pos.portSetIDs {
				if snap != nil && int(id) < len(snap.portSets) {
					union = union.Union(snap.portSets[id])
				}
			}
			eff = eff.Intersect(union.Intersect(nonZero))
		}
	}
	if v.ep.neg != nil {
		if v.ep.neg.ports != nil {
			eff = eff.Difference(v.ep.neg.ports.Intersect(nonZero))
		}
		for _, id := range v.ep.neg.portSetIDs {
			if snap != nil && int(id) < len(snap.portSets) {
				eff = eff.Difference(snap.portSets[id].Intersect(nonZero))
			}
		}
	}
	return eff, true
}

// EffectiveIfaceSets returns the resolved positive (if constrained) and negated
// (if constrained) interface sets for this endpoint.
func (v EndpointView) EffectiveIfaceSets(snap *SetSnapshot) (pos *IfaceSet, hasPos bool, neg *IfaceSet, hasNeg bool) {
	if v.ep == nil {
		return nil, false, nil, false
	}
	if v.ep.pos != nil && (v.ep.pos.ifaces != nil || len(v.ep.pos.ifaceIDs) > 0) {
		hasPos = true
		if v.ep.pos.ifaces != nil {
			pos = v.ep.pos.ifaces
		}
		if len(v.ep.pos.ifaceIDs) > 0 {
			union := &IfaceSet{}
			for _, id := range v.ep.pos.ifaceIDs {
				if snap != nil && int(id) < len(snap.ifaceSets) {
					union = union.Union(snap.ifaceSets[id])
				}
			}
			if pos != nil {
				pos = pos.Intersect(union)
			} else {
				pos = union
			}
		}
	}
	if v.ep.neg != nil && (v.ep.neg.ifaces != nil || len(v.ep.neg.ifaceIDs) > 0) {
		hasNeg = true
		neg = &IfaceSet{}
		if v.ep.neg.ifaces != nil {
			neg = neg.Union(v.ep.neg.ifaces)
		}
		for _, id := range v.ep.neg.ifaceIDs {
			if snap != nil && int(id) < len(snap.ifaceSets) {
				neg = neg.Union(snap.ifaceSets[id])
			}
		}
	}
	if hasPos && hasNeg && pos != nil {
		pos = pos.Difference(neg)
	}
	return pos, hasPos, neg, hasNeg
}

// HasIPPortConstraints reports whether addr_ports, not_addr_ports,
// ip_port_sets, or not_ip_port_sets are configured on this endpoint.
func (v EndpointView) HasIPPortConstraints() bool {
	if v.ep == nil {
		return false
	}
	if v.ep.pos != nil && (v.ep.pos.ipPorts != nil || len(v.ep.pos.ipPortIDs) > 0) {
		return true
	}
	if v.ep.neg != nil && (v.ep.neg.ipPorts != nil || len(v.ep.neg.ipPortIDs) > 0) {
		return true
	}
	return false
}

// Config returns a deep copy of the RuleConfig from which r was compiled.
func (r *Rule) Config() RuleConfig {
	return cloneRuleConfig(r.cfg)
}

// Src returns a read-only view of the rule's source endpoint matchers.
func (r *Rule) Src() EndpointView {
	return EndpointView{ep: r.src, cfg: r.cfg.Src}
}

// Dst returns a read-only view of the rule's destination endpoint matchers.
func (r *Rule) Dst() EndpointView {
	return EndpointView{ep: r.dst, cfg: r.cfg.Dst}
}

// PayloadPattern returns the rule's payload regex pattern, or "" if none.
func (r *Rule) PayloadPattern() string {
	return r.cfg.Payload
}

// IPFragment returns the rule's ip_fragment match requirement and whether it is set.
func (r *Rule) IPFragment() (val bool, set bool) {
	if r.ipFragment == nil {
		return false, false
	}
	return *r.ipFragment, true
}

func cloneEndpointMatch(e EndpointMatch) EndpointMatch {
	return EndpointMatch{
		Nets:          slices.Clone(e.Nets),
		ExceptNets:    slices.Clone(e.ExceptNets),
		NotNets:       slices.Clone(e.NotNets),
		IPSets:        slices.Clone(e.IPSets),
		NotIPSets:     slices.Clone(e.NotIPSets),
		Ports:         slices.Clone(e.Ports),
		NotPorts:      slices.Clone(e.NotPorts),
		PortSets:      slices.Clone(e.PortSets),
		NotPortSets:   slices.Clone(e.NotPortSets),
		AddrPorts:     slices.Clone(e.AddrPorts),
		NotAddrPorts:  slices.Clone(e.NotAddrPorts),
		IPPortSets:    slices.Clone(e.IPPortSets),
		NotIPPortSets: slices.Clone(e.NotIPPortSets),
		Ifaces:        slices.Clone(e.Ifaces),
		NotIfaces:     slices.Clone(e.NotIfaces),
		IfaceSets:     slices.Clone(e.IfaceSets),
		NotIfaceSets:  slices.Clone(e.NotIfaceSets),
		Selector:      e.Selector,
		NotSelector:   e.NotSelector,
	}
}

func cloneRuleConfig(c RuleConfig) RuleConfig {
	cp := RuleConfig{
		Name:          c.Name,
		Order:         c.Order,
		Action:        c.Action,
		Source:        c.Source.Clone(),
		Src:           cloneEndpointMatch(c.Src),
		Dst:           cloneEndpointMatch(c.Dst),
		Protos:        slices.Clone(c.Protos),
		NotProtos:     slices.Clone(c.NotProtos),
		IPFlags:       slices.Clone(c.IPFlags),
		NotIPFlags:    slices.Clone(c.NotIPFlags),
		TCPFlags:      slices.Clone(c.TCPFlags),
		NotTCPFlags:   slices.Clone(c.NotTCPFlags),
		ICMPTypes:     slices.Clone(c.ICMPTypes),
		NotICMPTypes:  slices.Clone(c.NotICMPTypes),
		ICMPCodes:     slices.Clone(c.ICMPCodes),
		NotICMPCodes:  slices.Clone(c.NotICMPCodes),
		States:        slices.Clone(c.States),
		NotStates:     slices.Clone(c.NotStates),
		Directions:    slices.Clone(c.Directions),
		NotDirections: slices.Clone(c.NotDirections),
		Meta:          cloneMap(c.Meta),
		NotMeta:       cloneMap(c.NotMeta),
		FlowMeta:      cloneMap(c.FlowMeta),
		NotFlowMeta:   cloneMap(c.NotFlowMeta),
		Payload:       c.Payload,
	}
	if c.IPFragment != nil {
		v := *c.IPFragment
		cp.IPFragment = &v
	}
	return cp
}
