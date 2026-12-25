package lint

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/selector"
)

// bitSet256 is an exact 256-bit set for uint8-valued domains (protocols, TCP
// flags, ICMP types, ICMP codes).
type bitSet256 [4]uint64

var fullBitSet256 = bitSet256{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}

func (b *bitSet256) set(v uint8) {
	b[v>>6] |= 1 << (v & 63)
}

func (b bitSet256) has(v uint8) bool {
	return b[v>>6]&(1<<(v&63)) != 0
}

func (b bitSet256) isEmpty() bool {
	return (b[0] | b[1] | b[2] | b[3]) == 0
}

func (b bitSet256) isAll() bool {
	return b == fullBitSet256
}

func (b bitSet256) intersect(other bitSet256) bitSet256 {
	return bitSet256{
		b[0] & other[0],
		b[1] & other[1],
		b[2] & other[2],
		b[3] & other[3],
	}
}

func (b bitSet256) difference(other bitSet256) bitSet256 {
	return bitSet256{
		b[0] &^ other[0],
		b[1] &^ other[1],
		b[2] &^ other[2],
		b[3] &^ other[3],
	}
}

func (b bitSet256) subsetOf(other bitSet256) bool {
	return b.difference(other).isEmpty()
}

func protoBitSet(vals []firecore.Proto) bitSet256 {
	var bs bitSet256
	for _, p := range vals {
		bs.set(uint8(p))
	}
	return bs
}

func uint8BitSet(vals []uint8) bitSet256 {
	var bs bitSet256
	for _, v := range vals {
		bs.set(v)
	}
	return bs
}

func tcpFlagsBitSet(specs []firecore.TCPFlags) bitSet256 {
	var bs bitSet256
	for v := range 256 {
		flags := firecore.TCPFlags(v)
		for _, want := range specs {
			if want == 0 {
				if flags == 0 {
					bs.set(uint8(v))
					break
				}
			} else if flags&want == want {
				bs.set(uint8(v))
				break
			}
		}
	}
	return bs
}

func ipFlagsBitMask(specs []firecore.IPFlags) uint8 {
	var mask uint8
	for v := range 8 {
		flags := firecore.IPFlags(v)
		for _, want := range specs {
			if want == 0 {
				if flags == 0 {
					mask |= 1 << v
					break
				}
			} else if flags&want == want {
				mask |= 1 << v
				break
			}
		}
	}
	return mask
}

// ruleDomain is the symbolic packet-and-endpoint set matched by a compiled Rule
// within its enclosing Policy. All set operations are sound: if a.subsumes(b)
// returns true, every packet matched by b is guaranteed to match a.
type ruleDomain struct {
	dir       firecore.Direction
	policySel *selector.Selector

	srcIP          *firecore.IPSet
	srcIPSet       bool
	dstIP          *firecore.IPSet
	dstIPSet       bool
	srcPort        *firecore.PortSet
	srcPortSet     bool
	dstPort        *firecore.PortSet
	dstPortSet     bool
	srcSel         *selector.Selector
	srcSelSet      bool
	dstSel         *selector.Selector
	dstSelSet      bool
	srcIfacePos    *firecore.IfaceSet
	srcIfaceHasPos bool
	srcIfaceNeg    *firecore.IfaceSet
	srcIfaceHasNeg bool
	dstIfacePos    *firecore.IfaceSet
	dstIfaceHasPos bool
	dstIfaceNeg    *firecore.IfaceSet
	dstIfaceHasNeg bool

	srcIPPortPos    *firecore.IPPortSet
	srcIPPortHasPos bool
	srcIPPortNeg    *firecore.IPPortSet
	srcIPPortHasNeg bool
	dstIPPortPos    *firecore.IPPortSet
	dstIPPortHasPos bool
	dstIPPortNeg    *firecore.IPPortSet
	dstIPPortHasNeg bool

	protos           bitSet256
	protosSet        bool
	tcpFlags         bitSet256
	tcpFlagsHasPos   bool
	tcpFlagsHasNeg   bool
	ipFlags          uint8
	ipFlagsHasPos    bool
	ipFlagsHasNeg    bool
	ipFrag           *bool
	icmpTypes        bitSet256
	icmpTypesHasPos  bool
	icmpTypesHasNeg  bool
	icmpCodes        bitSet256
	icmpCodesHasPos  bool
	icmpCodesHasNeg  bool
	states           uint8
	statesHasPos     bool
	statesHasNeg     bool
	flowDirs         uint8
	flowDirsHasPos   bool
	flowDirsHasNeg   bool
	meta             map[string]any
	notMeta          map[string]any
	flowMeta         map[string]any
	notFlowMeta      map[string]any
	payload          string
	cfg              firecore.RuleConfig
}

func buildRuleDomain(pol *firecore.Policy, r *firecore.Rule, snap *firecore.SetSnapshot) *ruleDomain {
	cfg := r.Config()
	srcView := r.Src()
	dstView := r.Dst()

	srcIP, srcIPSet := srcView.EffectiveIPSet(snap)
	dstIP, dstIPSet := dstView.EffectiveIPSet(snap)
	srcPort, srcPortSet := srcView.EffectivePortSet(snap)
	dstPort, dstPortSet := dstView.EffectivePortSet(snap)
	srcSel, srcSelSet := srcView.EffectiveSelector()
	dstSel, dstSelSet := dstView.EffectiveSelector()
	srcIfPos, srcIfHasPos, srcIfNeg, srcIfHasNeg := srcView.EffectiveIfaceSets(snap)
	dstIfPos, dstIfHasPos, dstIfNeg, dstIfHasNeg := dstView.EffectiveIfaceSets(snap)

	srcIPPPos, srcIPPHasPos, srcIPPNeg, srcIPPHasNeg := resolveIPPortSets(cfg.Src, snap)
	dstIPPPos, dstIPPHasPos, dstIPPNeg, dstIPPHasNeg := resolveIPPortSets(cfg.Dst, snap)

	protos := fullBitSet256
	protosSet := len(cfg.Protos) > 0 || len(cfg.NotProtos) > 0
	if len(cfg.Protos) > 0 {
		protos = protos.intersect(protoBitSet(cfg.Protos))
	}
	if len(cfg.NotProtos) > 0 {
		protos = protos.difference(protoBitSet(cfg.NotProtos))
	}

	tcpFlags := fullBitSet256
	tcpHasPos := len(cfg.TCPFlags) > 0
	tcpHasNeg := len(cfg.NotTCPFlags) > 0
	if tcpHasPos {
		tcpFlags = tcpFlags.intersect(tcpFlagsBitSet(cfg.TCPFlags))
	}
	if tcpHasNeg {
		tcpFlags = tcpFlags.difference(tcpFlagsBitSet(cfg.NotTCPFlags))
	}

	ipFlags := uint8(0xFF)
	ipHasPos := len(cfg.IPFlags) > 0
	ipHasNeg := len(cfg.NotIPFlags) > 0
	if ipHasPos {
		ipFlags &= ipFlagsBitMask(cfg.IPFlags)
	}
	if ipHasNeg {
		ipFlags &^= ipFlagsBitMask(cfg.NotIPFlags)
	}

	icmpTypes := fullBitSet256
	icmpTypesHasPos := len(cfg.ICMPTypes) > 0
	icmpTypesHasNeg := len(cfg.NotICMPTypes) > 0
	if icmpTypesHasPos {
		icmpTypes = icmpTypes.intersect(uint8BitSet(cfg.ICMPTypes))
	}
	if icmpTypesHasNeg {
		icmpTypes = icmpTypes.difference(uint8BitSet(cfg.NotICMPTypes))
	}

	icmpCodes := fullBitSet256
	icmpCodesHasPos := len(cfg.ICMPCodes) > 0
	icmpCodesHasNeg := len(cfg.NotICMPCodes) > 0
	if icmpCodesHasPos {
		icmpCodes = icmpCodes.intersect(uint8BitSet(cfg.ICMPCodes))
	}
	if icmpCodesHasNeg {
		icmpCodes = icmpCodes.difference(uint8BitSet(cfg.NotICMPCodes))
	}

	states := uint8(0x0F)
	statesHasPos := len(cfg.States) > 0
	statesHasNeg := len(cfg.NotStates) > 0
	if statesHasPos {
		var m uint8
		for _, s := range cfg.States {
			m |= 1 << uint(s)
		}
		states &= m
	}
	if statesHasNeg {
		for _, s := range cfg.NotStates {
			states &^= 1 << uint(s)
		}
	}

	flowDirs := uint8(0x03)
	flowDirsHasPos := len(cfg.Directions) > 0
	flowDirsHasNeg := len(cfg.NotDirections) > 0
	if flowDirsHasPos {
		var m uint8
		for _, d := range cfg.Directions {
			m |= 1 << uint(d)
		}
		flowDirs &= m
	}
	if flowDirsHasNeg {
		for _, d := range cfg.NotDirections {
			flowDirs &^= 1 << uint(d)
		}
	}

	return &ruleDomain{
		dir:             pol.Direction(),
		policySel:       pol.Selector(),
		srcIP:           srcIP,
		srcIPSet:        srcIPSet,
		dstIP:           dstIP,
		dstIPSet:        dstIPSet,
		srcPort:         srcPort,
		srcPortSet:      srcPortSet,
		dstPort:         dstPort,
		dstPortSet:      dstPortSet,
		srcSel:          srcSel,
		srcSelSet:       srcSelSet,
		dstSel:          dstSel,
		dstSelSet:       dstSelSet,
		srcIfacePos:     srcIfPos,
		srcIfaceHasPos:  srcIfHasPos,
		srcIfaceNeg:     srcIfNeg,
		srcIfaceHasNeg:  srcIfHasNeg,
		dstIfacePos:     dstIfPos,
		dstIfaceHasPos:  dstIfHasPos,
		dstIfaceNeg:     dstIfNeg,
		dstIfaceHasNeg:  dstIfHasNeg,
		srcIPPortPos:    srcIPPPos,
		srcIPPortHasPos: srcIPPHasPos,
		srcIPPortNeg:    srcIPPNeg,
		srcIPPortHasNeg: srcIPPHasNeg,
		dstIPPortPos:    dstIPPPos,
		dstIPPortHasPos: dstIPPHasPos,
		dstIPPortNeg:    dstIPPNeg,
		dstIPPortHasNeg: dstIPPHasNeg,
		protos:          protos,
		protosSet:       protosSet,
		tcpFlags:        tcpFlags,
		tcpFlagsHasPos:  tcpHasPos,
		tcpFlagsHasNeg:  tcpHasNeg,
		ipFlags:         ipFlags,
		ipFlagsHasPos:   ipHasPos,
		ipFlagsHasNeg:   ipHasNeg,
		ipFrag:          cfg.IPFragment,
		icmpTypes:       icmpTypes,
		icmpTypesHasPos: icmpTypesHasPos,
		icmpTypesHasNeg: icmpTypesHasNeg,
		icmpCodes:       icmpCodes,
		icmpCodesHasPos: icmpCodesHasPos,
		icmpCodesHasNeg: icmpCodesHasNeg,
		states:          states,
		statesHasPos:    statesHasPos,
		statesHasNeg:    statesHasNeg,
		flowDirs:        flowDirs,
		flowDirsHasPos:  flowDirsHasPos,
		flowDirsHasNeg:  flowDirsHasNeg,
		meta:            cfg.Meta,
		notMeta:         cfg.NotMeta,
		flowMeta:        cfg.FlowMeta,
		notFlowMeta:     cfg.NotFlowMeta,
		payload:         cfg.Payload,
		cfg:             cfg,
	}
}

func resolveIPPortSets(ep firecore.EndpointMatch, snap *firecore.SetSnapshot) (pos *firecore.IPPortSet, hasPos bool, neg *firecore.IPPortSet, hasNeg bool) {
	if len(ep.AddrPorts) > 0 || len(ep.IPPortSets) > 0 {
		hasPos = true
		var members []string
		members = append(members, ep.AddrPorts...)
		// For simplicity and soundness, collect inline + named members into a combined view.
		// Note: when both AddrPorts and IPPortSets are present they are ANDed at runtime;
		// if either is empty, pos becomes empty.
		var inlineSet *firecore.IPPortSet
		if len(ep.AddrPorts) > 0 {
			inlineSet, _ = firecore.NewIPPortSet(ep.AddrPorts)
		}
		var namedEmpty bool
		var namedMembers []string
		if len(ep.IPPortSets) > 0 {
			for _, name := range ep.IPPortSets {
				if snap != nil {
					if s, ok := snap.IPPortSet(name); ok && !s.IsEmpty() {
						for _, m := range s.Members() {
							namedMembers = append(namedMembers, fmt.Sprintf("%s,%s", m.Net.String(), m.Ports.String()))
						}
					}
				}
			}
			namedEmpty = len(namedMembers) == 0
		}
		switch {
		case len(ep.AddrPorts) > 0 && len(ep.IPPortSets) == 0:
			pos = inlineSet
		case len(ep.AddrPorts) == 0 && len(ep.IPPortSets) > 0:
			if namedEmpty {
				pos = &firecore.IPPortSet{}
			} else {
				pos, _ = firecore.NewIPPortSet(namedMembers)
			}
		default:
			if inlineSet.IsEmpty() || namedEmpty {
				pos = &firecore.IPPortSet{}
			} else {
				// Both non-empty; keep inline+named marker via non-empty set, exact check handled conservatively.
				_ = members
				pos = inlineSet
			}
		}
	}
	if len(ep.NotAddrPorts) > 0 || len(ep.NotIPPortSets) > 0 {
		hasNeg = true
		var negMembers []string
		negMembers = append(negMembers, ep.NotAddrPorts...)
		for _, name := range ep.NotIPPortSets {
			if snap != nil {
				if s, ok := snap.IPPortSet(name); ok {
					for _, m := range s.Members() {
						negMembers = append(negMembers, fmt.Sprintf("%s,%s", m.Net.String(), m.Ports.String()))
					}
				}
			}
		}
		neg, _ = firecore.NewIPPortSet(negMembers)
	}
	return pos, hasPos, neg, hasNeg
}

// isEmpty checks whether no packet can ever satisfy this rule's own criteria.
func (d *ruleDomain) isEmpty() (bool, string) {
	if d.protos.isEmpty() {
		return true, "protocol constraints exclude all protocols"
	}
	if d.srcIPSet && d.srcIP.IsEmpty() {
		return true, "source IP constraints match no addresses"
	}
	if d.dstIPSet && d.dstIP.IsEmpty() {
		return true, "destination IP constraints match no addresses"
	}
	if d.srcPortSet && d.srcPort.IsEmpty() {
		return true, "source port constraints match no active ports"
	}
	if d.dstPortSet && d.dstPort.IsEmpty() {
		return true, "destination port constraints match no active ports"
	}
	if d.srcSelSet && !d.srcSel.IsSatisfiable() {
		return true, "source selector is unsatisfiable"
	}
	if d.dstSelSet && !d.dstSel.IsSatisfiable() {
		return true, "destination selector is unsatisfiable"
	}
	if d.srcIfaceHasPos && d.srcIfacePos.IsEmpty() {
		return true, "source interface constraints match no interfaces"
	}
	if d.dstIfaceHasPos && d.dstIfacePos.IsEmpty() {
		return true, "destination interface constraints match no interfaces"
	}
	if d.srcIPPortHasPos && d.srcIPPortPos.IsEmpty() {
		return true, "source addr_port constraints match no endpoints"
	}
	if d.dstIPPortHasPos && d.dstIPPortPos.IsEmpty() {
		return true, "destination addr_port constraints match no endpoints"
	}
	if d.srcIPPortHasPos && d.srcIPPortHasNeg && d.srcIPPortPos.SubsetOf(d.srcIPPortNeg) {
		return true, "source addr_port constraints are completely excluded by negated addr_ports"
	}
	if d.dstIPPortHasPos && d.dstIPPortHasNeg && d.dstIPPortPos.SubsetOf(d.dstIPPortNeg) {
		return true, "destination addr_port constraints are completely excluded by negated addr_ports"
	}
	if d.tcpFlagsHasPos && d.tcpFlags.isEmpty() {
		return true, "TCP flag constraints are contradictory"
	}
	if d.ipFlagsHasPos && d.ipFlags == 0 {
		return true, "IP flag constraints are contradictory"
	}
	if d.icmpTypesHasPos && d.icmpTypes.isEmpty() {
		return true, "ICMP type constraints are contradictory"
	}
	if d.icmpCodesHasPos && d.icmpCodes.isEmpty() {
		return true, "ICMP code constraints are contradictory"
	}
	if d.statesHasPos && d.states == 0 {
		return true, "flow state constraints are contradictory"
	}
	if d.flowDirsHasPos && d.flowDirs == 0 {
		return true, "flow direction constraints are contradictory"
	}
	if metaContradicts(d.meta, d.notMeta) {
		return true, "meta and not_meta require and forbid the same key/value"
	}
	if metaContradicts(d.flowMeta, d.notFlowMeta) {
		return true, "flow_meta and not_flow_meta require and forbid the same key/value"
	}
	return false, ""
}

// isUnconstrained reports whether the rule places no effective restrictions on
// packets (an unconditional match-all rule within its policy).
func (d *ruleDomain) isUnconstrained() bool {
	if d.protosSet && !d.protos.isAll() {
		return false
	}
	if d.srcIPSet && !d.srcIP.IsAll() {
		return false
	}
	if d.dstIPSet && !d.dstIP.IsAll() {
		return false
	}
	if d.srcPortSet && !d.srcPort.IsAll() {
		return false
	}
	if d.dstPortSet && !d.dstPort.IsAll() {
		return false
	}
	if d.srcSelSet && !d.srcSel.IsTautology() {
		return false
	}
	if d.dstSelSet && !d.dstSel.IsTautology() {
		return false
	}
	if d.srcIfaceHasPos || d.srcIfaceHasNeg || d.dstIfaceHasPos || d.dstIfaceHasNeg {
		return false
	}
	if d.srcIPPortHasPos || d.srcIPPortHasNeg || d.dstIPPortHasPos || d.dstIPPortHasNeg {
		return false
	}
	if d.tcpFlagsHasPos || d.tcpFlagsHasNeg || d.ipFlagsHasPos || d.ipFlagsHasNeg || d.ipFrag != nil {
		return false
	}
	if d.icmpTypesHasPos || d.icmpTypesHasNeg || d.icmpCodesHasPos || d.icmpCodesHasNeg {
		return false
	}
	if d.statesHasPos || d.statesHasNeg || d.flowDirsHasPos || d.flowDirsHasNeg {
		return false
	}
	if len(d.meta) > 0 || len(d.notMeta) > 0 || len(d.flowMeta) > 0 || len(d.notFlowMeta) > 0 {
		return false
	}
	if d.payload != "" {
		return false
	}
	return true
}

// subsumes reports whether every packet/endpoint matching other is guaranteed
// to also match d (sound static implication: other => d).
func (d *ruleDomain) subsumes(other *ruleDomain) bool {
	// Direction & policy selector
	if d.dir != firecore.DirectionAny && d.dir != other.dir {
		return false
	}
	if !other.policySel.SubsetOf(d.policySel) {
		return false
	}

	// Protocol set
	if !other.protos.subsetOf(d.protos) {
		return false
	}

	// Source & destination IPs
	if d.srcIPSet && !other.srcIP.SubsetOf(d.srcIP) {
		return false
	}
	if d.dstIPSet && !other.dstIP.SubsetOf(d.dstIP) {
		return false
	}

	// Source & destination ports
	if d.srcPortSet && !other.srcPort.SubsetOf(d.srcPort) {
		return false
	}
	if d.dstPortSet && !other.dstPort.SubsetOf(d.dstPort) {
		return false
	}

	// Source & destination selectors
	if d.srcSelSet && !other.srcSel.SubsetOf(d.srcSel) {
		return false
	}
	if d.dstSelSet && !other.dstSel.SubsetOf(d.dstSel) {
		return false
	}

	// Interfaces
	if !ifaceSubsumes(d.srcIfacePos, d.srcIfaceHasPos, d.srcIfaceNeg, d.srcIfaceHasNeg,
		other.srcIfacePos, other.srcIfaceHasPos, other.srcIfaceNeg, other.srcIfaceHasNeg) {
		return false
	}
	if !ifaceSubsumes(d.dstIfacePos, d.dstIfaceHasPos, d.dstIfaceNeg, d.dstIfaceHasNeg,
		other.dstIfacePos, other.dstIfaceHasPos, other.dstIfaceNeg, other.dstIfaceHasNeg) {
		return false
	}

	// IPPortSets (conservative when negated or combined)
	if !ipPortSubsumes(d.cfg.Src, d.srcIPPortPos, d.srcIPPortHasPos, d.srcIPPortHasNeg,
		other.cfg.Src, other.srcIPPortPos, other.srcIPPortHasPos, other.srcIPPortHasNeg) {
		return false
	}
	if !ipPortSubsumes(d.cfg.Dst, d.dstIPPortPos, d.dstIPPortHasPos, d.dstIPPortHasNeg,
		other.cfg.Dst, other.dstIPPortPos, other.dstIPPortHasPos, other.dstIPPortHasNeg) {
		return false
	}

	// TCP flags, IP flags, ICMP types/codes, flow states, flow directions
	if !guardedBitSet256Subsumes(d.tcpFlags, d.tcpFlagsHasPos, d.tcpFlagsHasNeg,
		other.tcpFlags, other.tcpFlagsHasPos, other.tcpFlagsHasNeg) {
		return false
	}
	if !guardedMask8Subsumes(d.ipFlags, d.ipFlagsHasPos, d.ipFlagsHasNeg,
		other.ipFlags, other.ipFlagsHasPos, other.ipFlagsHasNeg) {
		return false
	}
	if d.ipFrag != nil {
		if other.ipFrag == nil || *d.ipFrag != *other.ipFrag {
			return false
		}
	}
	if !guardedBitSet256Subsumes(d.icmpTypes, d.icmpTypesHasPos, d.icmpTypesHasNeg,
		other.icmpTypes, other.icmpTypesHasPos, other.icmpTypesHasNeg) {
		return false
	}
	if !guardedBitSet256Subsumes(d.icmpCodes, d.icmpCodesHasPos, d.icmpCodesHasNeg,
		other.icmpCodes, other.icmpCodesHasPos, other.icmpCodesHasNeg) {
		return false
	}
	if !guardedMask8Subsumes(d.states, d.statesHasPos, d.statesHasNeg,
		other.states, other.statesHasPos, other.statesHasNeg) {
		return false
	}
	if !guardedMask8Subsumes(d.flowDirs, d.flowDirsHasPos, d.flowDirsHasNeg,
		other.flowDirs, other.flowDirsHasPos, other.flowDirsHasNeg) {
		return false
	}

	// Metadata
	if !metaSubsumes(d.meta, d.notMeta, other.meta, other.notMeta) {
		return false
	}
	if !metaSubsumes(d.flowMeta, d.notFlowMeta, other.flowMeta, other.notFlowMeta) {
		return false
	}

	// Payload regex
	if d.payload != "" && d.payload != other.payload {
		return false
	}

	return true
}

func ifaceSubsumes(
	aPos *firecore.IfaceSet, aHasPos bool, aNeg *firecore.IfaceSet, aHasNeg bool,
	bPos *firecore.IfaceSet, bHasPos bool, bNeg *firecore.IfaceSet, bHasNeg bool,
) bool {
	if !aHasPos && !aHasNeg {
		return true
	}
	if aHasPos {
		if !bHasPos {
			return false
		}
		return bPos.SubsetOf(aPos)
	}
	// a has only negated iface constraints: every iface matched by b must not be in aNeg.
	if bHasPos {
		return !bPos.Overlaps(aNeg)
	}
	if bHasNeg {
		return aNeg.SubsetOf(bNeg)
	}
	return false
}

func ipPortSubsumes(
	aCfg firecore.EndpointMatch, aPos *firecore.IPPortSet, aHasPos, aHasNeg bool,
	bCfg firecore.EndpointMatch, bPos *firecore.IPPortSet, bHasPos, bHasNeg bool,
) bool {
	if !aHasPos && !aHasNeg {
		return true
	}
	// If either side combines both AddrPorts and IPPortSets (AND semantics) or uses negations,
	// require exact config equality for soundness.
	aCombined := len(aCfg.AddrPorts) > 0 && len(aCfg.IPPortSets) > 0
	bCombined := len(bCfg.AddrPorts) > 0 && len(bCfg.IPPortSets) > 0
	if aHasNeg || aCombined || bCombined {
		return slices.Equal(aCfg.AddrPorts, bCfg.AddrPorts) &&
			slices.Equal(aCfg.IPPortSets, bCfg.IPPortSets) &&
			slices.Equal(aCfg.NotAddrPorts, bCfg.NotAddrPorts) &&
			slices.Equal(aCfg.NotIPPortSets, bCfg.NotIPPortSets)
	}
	if !bHasPos {
		return false
	}
	return bPos.SubsetOf(aPos)
}

func guardedBitSet256Subsumes(a bitSet256, aHasPos, aHasNeg bool, b bitSet256, bHasPos, bHasNeg bool) bool {
	if !aHasPos && !aHasNeg {
		return true
	}
	// Positive constraint on a requires header presence (HasTCP/HasICMP), so b must also require it.
	if aHasPos && !bHasPos {
		return false
	}
	return b.subsetOf(a)
}

func guardedMask8Subsumes(a uint8, aHasPos, aHasNeg bool, b uint8, bHasPos, bHasNeg bool) bool {
	if !aHasPos && !aHasNeg {
		return true
	}
	if aHasPos && !bHasPos {
		return false
	}
	return (b &^ a) == 0
}

func metaContradicts(pos, neg map[string]any) bool {
	if len(pos) == 0 || len(neg) == 0 {
		return false
	}
	for k, pv := range pos {
		if nv, ok := neg[k]; ok && valuesEqual(pv, nv) {
			return true
		}
	}
	return false
}

func metaSubsumes(aPos, aNeg, bPos, bNeg map[string]any) bool {
	for k, av := range aPos {
		bv, ok := bPos[k]
		if !ok || !valuesEqual(av, bv) {
			return false
		}
	}
	for k, av := range aNeg {
		if bv, ok := bNeg[k]; ok && valuesEqual(av, bv) {
			continue
		}
		// If b requires a *different* value for key k, then b guarantees k != av.
		if bv, ok := bPos[k]; ok && !valuesEqual(av, bv) {
			continue
		}
		return false
	}
	return true
}

func valuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	switch {
	case va.CanInt() && vb.CanInt():
		return va.Int() == vb.Int()
	case va.CanUint() && vb.CanUint():
		return va.Uint() == vb.Uint()
	case va.CanInt() && vb.CanUint():
		i := va.Int()
		return i >= 0 && uint64(i) == vb.Uint()
	case va.CanUint() && vb.CanInt():
		i := vb.Int()
		return i >= 0 && va.Uint() == uint64(i)
	case va.CanFloat() && vb.CanFloat():
		return va.Float() == vb.Float()
	default:
		return reflect.DeepEqual(a, b)
	}
}
