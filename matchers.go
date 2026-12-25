package firecore

import (
	"bytes"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"

	"github.com/mazdakn/firecore/selector"
)

// byteSet is an immutable 256-bit lookup table for uint8-backed values
// (protocol numbers, ICMP types, ICMP codes).
type byteSet[T ~uint8] [4]uint64

func newByteSet[T ~uint8](vals []T) *byteSet[T] {
	if len(vals) == 0 {
		return nil
	}
	var bs byteSet[T]
	for _, v := range vals {
		bs[v>>6] |= 1 << (v & 63)
	}
	return &bs
}

func (b *byteSet[T]) match(v T) bool {
	return b[v>>6]&(1<<(v&63)) != 0
}

// flagSet is an immutable OR-list of bitmask flag specs (TCP or IP flags).
// A zero spec matches only when no flags are set (e.g. TCP NULL scan); a
// non-zero spec matches when all bits in the spec are set.
type flagSet[T ~uint8] []T

func newFlagSet[T ~uint8](vals []T) flagSet[T] {
	if len(vals) == 0 {
		return nil
	}
	return slices.Clone(vals)
}

func (s flagSet[T]) match(flags T) bool {
	for _, want := range s {
		if want == 0 {
			if flags == 0 {
				return true
			}
			continue
		}
		if flags&want == want {
			return true
		}
	}
	return false
}

func buildBitmask[T ~uint8](kind string, vals []T, maxVal T) (uint8, error) {
	var mask uint8
	for _, v := range vals {
		if v > maxVal {
			return 0, fmt.Errorf("invalid %s %v", kind, v)
		}
		mask |= uint8(1 << uint(v))
	}
	return mask, nil
}

type metaEntry struct {
	key string
	val any
}

// metaMatcher is an immutable, sorted list of metadata key/value assertions.
type metaMatcher []metaEntry

func newMetaMatcher(entries map[string]any) (metaMatcher, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make(metaMatcher, 0, len(entries))
	for _, k := range slices.Sorted(maps.Keys(entries)) {
		if k == "" {
			return nil, fmt.Errorf("meta key must not be empty")
		}
		out = append(out, metaEntry{
			key: k,
			val: cloneValue(entries[k]),
		})
	}
	return out, nil
}

func (m metaMatcher) matchPacket(mg MetaGetter, negate bool) bool {
	if len(m) == 0 {
		return true
	}
	if mg == nil {
		return negate
	}
	for _, e := range m {
		got, ok := mg.GetMeta(e.key)
		matched := ok && metaEqual(got, e.val)
		if matched == negate {
			return false
		}
	}
	return true
}

func (m metaMatcher) matchFlow(mm MetaMatcher, negate bool) bool {
	if len(m) == 0 {
		return true
	}
	if mm == nil {
		return negate
	}
	for _, e := range m {
		matched := mm.MatchMeta(e.key, e.val, metaEqual)
		if matched == negate {
			return false
		}
	}
	return true
}

func cloneMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneValue(v)
	}
	return dst
}

func cloneValue(v any) any {
	switch x := v.(type) {
	case []byte:
		return bytes.Clone(x)
	case []string:
		return slices.Clone(x)
	case []any:
		if x == nil {
			return []any(nil)
		}
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneValue(item)
		}
		return out
	case map[string]any:
		return cloneMap(x)
	default:
		return v
	}
}

func metaEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch x := a.(type) {
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case int:
		if y, ok := b.(int); ok {
			return x == y
		}
	case float64:
		if y, ok := b.(float64); ok {
			return x == y
		}
	case []byte:
		y, ok := b.([]byte)
		return ok && bytes.Equal(x, y)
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

// endpointHalf holds compiled match conditions for one polarity (positive or
// negated) of an endpoint (source or destination).
type endpointHalf struct {
	ips        *IPSet
	ipSetIDs   []SetID
	ports      *PortSet
	portSetIDs []SetID
	ipPorts    *IPPortSet
	ipPortIDs  []SetID
	ifaces     *IfaceSet
	ifaceIDs   []SetID
	sel        *selector.Selector
}

func (h *endpointHalf) isEmpty() bool {
	return h == nil || (h.ips == nil &&
		len(h.ipSetIDs) == 0 &&
		h.ports == nil &&
		len(h.portSetIDs) == 0 &&
		h.ipPorts == nil &&
		len(h.ipPortIDs) == 0 &&
		h.ifaces == nil &&
		len(h.ifaceIDs) == 0 &&
		h.sel == nil)
}

func hasEndpointPort(ap netip.AddrPort) bool {
	return ap.IsValid() && ap.Port() != 0
}

func (h *endpointHalf) match(ap netip.AddrPort, iface string, labels LabelLookup, snap *SetSnapshot, negate bool) bool {
	if h == nil {
		return true
	}
	if h.ips != nil && h.ips.Match(ap.Addr()) == negate {
		return false
	}
	if len(h.ipSetIDs) > 0 && snap.matchAnyIPSet(h.ipSetIDs, ap.Addr()) == negate {
		return false
	}
	if h.ports != nil {
		matched := hasEndpointPort(ap) && h.ports.Match(ap.Port())
		if matched == negate {
			return false
		}
	}
	if len(h.portSetIDs) > 0 {
		matched := hasEndpointPort(ap) && snap.matchAnyPortSet(h.portSetIDs, ap.Port())
		if matched == negate {
			return false
		}
	}
	if h.ipPorts != nil && h.ipPorts.Match(ap) == negate {
		return false
	}
	if len(h.ipPortIDs) > 0 && snap.matchAnyIPPortSet(h.ipPortIDs, ap) == negate {
		return false
	}
	if h.ifaces != nil && h.ifaces.Match(iface) == negate {
		return false
	}
	if len(h.ifaceIDs) > 0 && snap.matchAnyIfaceSet(h.ifaceIDs, iface) == negate {
		return false
	}
	if h.sel != nil && h.sel.Match(labels) == negate {
		return false
	}
	return true
}

func (h *endpointHalf) matchDetailed(prefix string, ap netip.AddrPort, iface string, labels LabelLookup, snap *SetSnapshot, negate bool, out *[]CriterionResult) bool {
	if h == nil {
		return true
	}
	allOK := true
	negPrefix := ""
	if negate {
		negPrefix = "not_"
	}
	record := func(field string, ok bool) {
		*out = append(*out, CriterionResult{Field: prefix + "." + negPrefix + field, Matched: ok})
		if !ok {
			allOK = false
		}
	}
	if h.ips != nil {
		record("nets", h.ips.Match(ap.Addr()) != negate)
	}
	if len(h.ipSetIDs) > 0 {
		record("ip_sets", snap.matchAnyIPSet(h.ipSetIDs, ap.Addr()) != negate)
	}
	if h.ports != nil {
		matched := hasEndpointPort(ap) && h.ports.Match(ap.Port())
		record("ports", matched != negate)
	}
	if len(h.portSetIDs) > 0 {
		matched := hasEndpointPort(ap) && snap.matchAnyPortSet(h.portSetIDs, ap.Port())
		record("port_sets", matched != negate)
	}
	if h.ipPorts != nil {
		record("addr_ports", h.ipPorts.Match(ap) != negate)
	}
	if len(h.ipPortIDs) > 0 {
		record("ip_port_sets", snap.matchAnyIPPortSet(h.ipPortIDs, ap) != negate)
	}
	if h.ifaces != nil {
		record("ifaces", h.ifaces.Match(iface) != negate)
	}
	if len(h.ifaceIDs) > 0 {
		record("iface_sets", snap.matchAnyIfaceSet(h.ifaceIDs, iface) != negate)
	}
	if h.sel != nil {
		record("selector", h.sel.Match(labels) != negate)
	}
	return allOK
}

type compiledEndpoint struct {
	pos *endpointHalf
	neg *endpointHalf
}

func compileEndpoint(cfg EndpointMatch, snap *SetSnapshot) (*compiledEndpoint, error) {
	if len(cfg.ExceptNets) > 0 && len(cfg.Nets) == 0 {
		return nil, fmt.Errorf("except_nets requires nets to be specified")
	}

	pos, err := compileEndpointHalf(
		cfg.Nets, cfg.ExceptNets, cfg.IPSets,
		cfg.Ports, cfg.PortSets,
		cfg.AddrPorts, cfg.IPPortSets,
		cfg.Ifaces, cfg.IfaceSets,
		cfg.Selector,
		snap,
	)
	if err != nil {
		return nil, err
	}
	neg, err := compileEndpointHalf(
		cfg.NotNets, nil, cfg.NotIPSets,
		cfg.NotPorts, cfg.NotPortSets,
		cfg.NotAddrPorts, cfg.NotIPPortSets,
		cfg.NotIfaces, cfg.NotIfaceSets,
		cfg.NotSelector,
		snap,
	)
	if err != nil {
		return nil, err
	}
	if pos == nil && neg == nil {
		return nil, nil
	}
	return &compiledEndpoint{pos: pos, neg: neg}, nil
}

func compileEndpointHalf(
	nets, exceptNets, ipSetNames []string,
	ports []PortRange, portSetNames []string,
	addrPorts, ipPortSetNames []string,
	ifaces, ifaceSetNames []string,
	selExpr string,
	snap *SetSnapshot,
) (*endpointHalf, error) {
	h := &endpointHalf{}
	var err error

	if len(nets) > 0 {
		if h.ips, err = NewIPSet(IPSetConfig{Include: nets, Except: exceptNets}); err != nil {
			return nil, err
		}
	}
	if len(ipSetNames) > 0 {
		h.ipSetIDs = make([]SetID, len(ipSetNames))
		for i, name := range ipSetNames {
			id, ok := snap.lookupIPSetID(name)
			if !ok {
				return nil, fmt.Errorf("unknown ip_set %q", name)
			}
			h.ipSetIDs[i] = id
		}
	}
	if len(ports) > 0 {
		if h.ports, err = NewPortSet(ports); err != nil {
			return nil, err
		}
	}
	if len(portSetNames) > 0 {
		h.portSetIDs = make([]SetID, len(portSetNames))
		for i, name := range portSetNames {
			id, ok := snap.lookupPortSetID(name)
			if !ok {
				return nil, fmt.Errorf("unknown port_set %q", name)
			}
			h.portSetIDs[i] = id
		}
	}
	if len(addrPorts) > 0 {
		if h.ipPorts, err = NewIPPortSet(addrPorts); err != nil {
			return nil, err
		}
	}
	if len(ipPortSetNames) > 0 {
		h.ipPortIDs = make([]SetID, len(ipPortSetNames))
		for i, name := range ipPortSetNames {
			id, ok := snap.lookupIPPortSetID(name)
			if !ok {
				return nil, fmt.Errorf("unknown ip_port_set %q", name)
			}
			h.ipPortIDs[i] = id
		}
	}
	if len(ifaces) > 0 {
		if h.ifaces, err = NewIfaceSet(ifaces); err != nil {
			return nil, err
		}
	}
	if len(ifaceSetNames) > 0 {
		h.ifaceIDs = make([]SetID, len(ifaceSetNames))
		for i, name := range ifaceSetNames {
			id, ok := snap.lookupIfaceSetID(name)
			if !ok {
				return nil, fmt.Errorf("unknown iface_set %q", name)
			}
			h.ifaceIDs[i] = id
		}
	}
	if selExpr != "" {
		if h.sel, err = selector.Parse(selExpr); err != nil {
			return nil, err
		}
	}
	if h.isEmpty() {
		return nil, nil
	}
	return h, nil
}

func (e *compiledEndpoint) match(ap netip.AddrPort, iface string, labels LabelLookup, snap *SetSnapshot) bool {
	if e == nil {
		return true
	}
	if e.pos != nil && !e.pos.match(ap, iface, labels, snap, false) {
		return false
	}
	if e.neg != nil && !e.neg.match(ap, iface, labels, snap, true) {
		return false
	}
	return true
}

func (e *compiledEndpoint) matchDetailed(prefix string, ap netip.AddrPort, iface string, labels LabelLookup, snap *SetSnapshot, out *[]CriterionResult) bool {
	if e == nil {
		return true
	}
	posOK := e.pos == nil || e.pos.matchDetailed(prefix, ap, iface, labels, snap, false, out)
	negOK := e.neg == nil || e.neg.matchDetailed(prefix, ap, iface, labels, snap, true, out)
	return posOK && negOK
}
