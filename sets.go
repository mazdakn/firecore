package firecore

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const maxIfaceNameLen = 15

// ValidateIfaceName checks that name is a syntactically valid network interface
// identifier (non-empty, <= 15 bytes, no path separators/whitespace/control).
func ValidateIfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name must not be empty")
	}
	if len(name) > maxIfaceNameLen {
		return fmt.Errorf("interface name %q exceeds %d bytes", name, maxIfaceNameLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("invalid interface name %q", name)
	}
	if strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("interface name %q must not contain path separators", name)
	}
	if strings.IndexFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return fmt.Errorf("interface name %q must not contain whitespace or control characters", name)
	}
	return nil
}

// PortRange represents an inclusive TCP/UDP port range [Start, End].
type PortRange struct {
	Start uint16
	End   uint16
}

// SinglePort returns a PortRange matching a single port.
func SinglePort(port uint16) PortRange {
	return PortRange{Start: port, End: port}
}

// Contains reports whether p falls within [Start, End].
func (r PortRange) Contains(p uint16) bool {
	return p >= r.Start && p <= r.End
}

// IsSingle reports whether the range covers exactly one port.
func (r PortRange) IsSingle() bool {
	return r.Start == r.End
}

// String formats the PortRange as "N" or "Start-End".
func (r PortRange) String() string {
	if r.Start == r.End {
		return strconv.Itoa(int(r.Start))
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

var wellKnownPorts = map[string]uint16{
	"ftp":        21,
	"ssh":        22,
	"telnet":     23,
	"smtp":       25,
	"dns":        53,
	"http":       80,
	"pop3":       110,
	"imap":       143,
	"ldap":       389,
	"https":      443,
	"smb":        445,
	"mysql":      3306,
	"rdp":        3389,
	"postgresql": 5432,
	"redis":      6379,
	"mongodb":    27017,
}

// ParsePortRange parses a port number ("80"), well-known name ("https"), or
// inclusive range ("8000-8080").
func ParsePortRange(s string) (PortRange, error) {
	trimmed := strings.TrimSpace(s)
	if startStr, endStr, ok := strings.Cut(trimmed, "-"); ok && startStr != "" {
		start, err := strconv.ParseUint(strings.TrimSpace(startStr), 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("invalid port range start %q in %q", startStr, s)
		}
		end, err := strconv.ParseUint(strings.TrimSpace(endStr), 10, 16)
		if err != nil {
			return PortRange{}, fmt.Errorf("invalid port range end %q in %q", endStr, s)
		}
		if end < start {
			return PortRange{}, fmt.Errorf("port range end %d must be >= start %d", end, start)
		}
		return PortRange{Start: uint16(start), End: uint16(end)}, nil
	}
	if n, ok := wellKnownPorts[strings.ToLower(trimmed)]; ok {
		return PortRange{Start: n, End: n}, nil
	}
	n, err := strconv.ParseUint(trimmed, 10, 16)
	if err != nil {
		return PortRange{}, fmt.Errorf("unknown port: %s", s)
	}
	return PortRange{Start: uint16(n), End: uint16(n)}, nil
}

// MarshalJSON encodes single ports as numbers and ranges as "start-end" strings.
func (r PortRange) MarshalJSON() ([]byte, error) {
	if r.End < r.Start {
		return nil, fmt.Errorf("invalid port range %d-%d", r.Start, r.End)
	}
	if r.Start == r.End {
		return json.Marshal(r.Start)
	}
	return json.Marshal(r.String())
}

// UnmarshalJSON decodes a JSON number (80), string ("80", "http", "8000-8080"),
// or object ({"start": 8000, "end": 8080}).
func (r *PortRange) UnmarshalJSON(data []byte) error {
	var num uint16
	if err := json.Unmarshal(data, &num); err == nil {
		*r = PortRange{Start: num, End: num}
		return nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err == nil {
		pr, err := ParsePortRange(raw)
		if err != nil {
			return err
		}
		*r = pr
		return nil
	}
	var obj struct {
		Start uint16 `json:"start"`
		End   uint16 `json:"end"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		if obj.End < obj.Start {
			return fmt.Errorf("port range end %d must be >= start %d", obj.End, obj.Start)
		}
		*r = PortRange{Start: obj.Start, End: obj.End}
		return nil
	}
	return fmt.Errorf("invalid port range %s", string(data))
}

func normalizeAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() {
		if p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
		}
		return netip.PrefixFrom(p.Addr().WithZone(""), p.Bits()).Masked()
	}
	return netip.PrefixFrom(normalizeAddr(p.Addr()), p.Bits()).Masked()
}

func parseCIDROrIP(v string) (netip.Prefix, error) {
	trimmed := strings.TrimSpace(v)
	if prefix, err := netip.ParsePrefix(trimmed); err == nil {
		return normalizePrefix(prefix), nil
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		addr = normalizeAddr(addr)
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.Prefix{}, fmt.Errorf("invalid IP/CIDR %q", v)
}

type ipList struct {
	exact map[netip.Addr]struct{}
	nets  []netip.Prefix
}

func newIPList(entries []string) (*ipList, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	l := &ipList{}
	for _, raw := range entries {
		prefix, err := parseCIDROrIP(raw)
		if err != nil {
			return nil, err
		}
		if prefix.IsSingleIP() {
			if l.exact == nil {
				l.exact = make(map[netip.Addr]struct{})
			}
			l.exact[prefix.Addr()] = struct{}{}
			continue
		}
		if !slices.Contains(l.nets, prefix) {
			l.nets = append(l.nets, prefix)
		}
	}
	return l, nil
}

func (l *ipList) match(ip netip.Addr) bool {
	if l == nil {
		return false
	}
	if _, ok := l.exact[ip]; ok {
		return true
	}
	for _, prefix := range l.nets {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// IPSetConfig defines an immutable set of included IPs/CIDRs with optional
// excluded IPs/CIDRs (e.g., Kubernetes ipBlock.except).
type IPSetConfig struct {
	Include []string `json:"include,omitempty"`
	Except  []string `json:"except,omitempty"`
}

// IPSet is an immutable, lock-free IP/CIDR matcher supporting exclusions.
type IPSet struct {
	include *ipList
	except  *ipList
}

// NewIPSet compiles an IPSet from included and optional excluded IP/CIDR entries.
func NewIPSet(cfg IPSetConfig) (*IPSet, error) {
	if len(cfg.Include) == 0 && len(cfg.Except) == 0 {
		return &IPSet{}, nil
	}
	inc, err := newIPList(cfg.Include)
	if err != nil {
		return nil, err
	}
	exc, err := newIPList(cfg.Except)
	if err != nil {
		return nil, err
	}
	return &IPSet{include: inc, except: exc}, nil
}

// Match reports whether ip is in Include and not in Except.
func (s *IPSet) Match(ip netip.Addr) bool {
	if s == nil || s.include == nil || !ip.IsValid() {
		return false
	}
	ip = normalizeAddr(ip)
	if !s.include.match(ip) {
		return false
	}
	if s.except != nil && s.except.match(ip) {
		return false
	}
	return true
}

// PortSetConfig defines a set of exact ports and inclusive port ranges.
type PortSetConfig struct {
	Ports []PortRange `json:"ports,omitempty"`
}

// PortSet is an immutable, lock-free port matcher supporting both exact ports
// and port ranges.
type PortSet struct {
	exact  map[uint16]struct{}
	ranges []PortRange
}

// NewPortSet compiles a PortSet from PortRange entries.
func NewPortSet(ports []PortRange) (*PortSet, error) {
	if len(ports) == 0 {
		return &PortSet{}, nil
	}
	ps := &PortSet{}
	for _, pr := range ports {
		if pr.End < pr.Start {
			return nil, fmt.Errorf("invalid port range %d-%d: end must be >= start", pr.Start, pr.End)
		}
		if pr.IsSingle() {
			if ps.exact == nil {
				ps.exact = make(map[uint16]struct{})
			}
			ps.exact[pr.Start] = struct{}{}
			continue
		}
		if !slices.Contains(ps.ranges, pr) {
			ps.ranges = append(ps.ranges, pr)
		}
	}
	return ps, nil
}

// Match reports whether port matches any exact port or port range in the set.
func (p *PortSet) Match(port uint16) bool {
	if p == nil {
		return false
	}
	if _, ok := p.exact[port]; ok {
		return true
	}
	for _, r := range p.ranges {
		if r.Contains(port) {
			return true
		}
	}
	return false
}

// IPPortSetConfig defines a set of "ip:port" or "cidr,port-range" members.
type IPPortSetConfig struct {
	Members []string `json:"members,omitempty"`
}

type ipPortMember struct {
	net   netip.Prefix
	ports PortRange
}

func (m ipPortMember) isExact() bool {
	return m.net.IsSingleIP() && m.ports.IsSingle()
}

// IPPortSet is an immutable set of exact ip:port pairs and CIDR/port-range
// members.
type IPPortSet struct {
	exact   map[netip.AddrPort]struct{}
	members []ipPortMember
}

// NewIPPortSet compiles an IPPortSet from string members.
func NewIPPortSet(entries []string) (*IPPortSet, error) {
	if len(entries) == 0 {
		return &IPPortSet{}, nil
	}
	s := &IPPortSet{}
	for _, raw := range entries {
		m, err := parseIPPortMember(raw)
		if err != nil {
			return nil, err
		}
		if m.isExact() {
			if s.exact == nil {
				s.exact = make(map[netip.AddrPort]struct{})
			}
			s.exact[netip.AddrPortFrom(m.net.Addr(), m.ports.Start)] = struct{}{}
			continue
		}
		if !slices.Contains(s.members, m) {
			s.members = append(s.members, m)
		}
	}
	return s, nil
}

// Match reports whether ap matches any member in the set.
func (s *IPPortSet) Match(ap netip.AddrPort) bool {
	if s == nil || !ap.IsValid() {
		return false
	}
	ip := normalizeAddr(ap.Addr())
	p := ap.Port()
	if _, ok := s.exact[netip.AddrPortFrom(ip, p)]; ok {
		return true
	}
	for _, m := range s.members {
		if m.net.Contains(ip) && m.ports.Contains(p) {
			return true
		}
	}
	return false
}

func parseIPPortMember(v string) (ipPortMember, error) {
	ipExpr, portExpr, ok := strings.Cut(v, ",")
	if !ok {
		if ap, err := netip.ParseAddrPort(strings.TrimSpace(v)); err == nil {
			addr := normalizeAddr(ap.Addr())
			p := ap.Port()
			return ipPortMember{
				net:   netip.PrefixFrom(addr, addr.BitLen()),
				ports: PortRange{Start: p, End: p},
			}, nil
		}
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	if strings.Contains(portExpr, ",") {
		return ipPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	ipnet, err := parseCIDROrIP(ipExpr)
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid ip in %q: %w", v, err)
	}
	pr, err := ParsePortRange(portExpr)
	if err != nil {
		return ipPortMember{}, fmt.Errorf("invalid port in %q: %w", v, err)
	}
	return ipPortMember{net: ipnet, ports: pr}, nil
}

// IfaceSetConfig defines a set of validated network interface names.
type IfaceSetConfig struct {
	Ifaces []string `json:"ifaces,omitempty"`
}

// IfaceSet is an immutable set of validated interface names.
type IfaceSet struct {
	names map[string]struct{}
}

// NewIfaceSet compiles an IfaceSet from validated interface names.
func NewIfaceSet(ifaces []string) (*IfaceSet, error) {
	if len(ifaces) == 0 {
		return &IfaceSet{}, nil
	}
	m := make(map[string]struct{}, len(ifaces))
	for _, name := range ifaces {
		if err := ValidateIfaceName(name); err != nil {
			return nil, err
		}
		m[name] = struct{}{}
	}
	return &IfaceSet{names: m}, nil
}

// Match reports whether iface is in the set.
func (s *IfaceSet) Match(iface string) bool {
	if s == nil {
		return false
	}
	_, ok := s.names[iface]
	return ok
}

// SetsConfig holds named reusable sets referenced by rules in an EngineConfig.
type SetsConfig struct {
	IPSets     map[string]IPSetConfig     `json:"ip_sets,omitempty"`
	PortSets   map[string]PortSetConfig   `json:"port_sets,omitempty"`
	IPPortSets map[string]IPPortSetConfig `json:"ip_port_sets,omitempty"`
	IfaceSets  map[string]IfaceSetConfig  `json:"iface_sets,omitempty"`
}

// SetID is a dense compile-time index into a SetSnapshot.
type SetID uint32

// SetSnapshot is an immutable, lock-free table of named sets indexed by SetID.
type SetSnapshot struct {
	ipSetIdx     map[string]SetID
	ipSets       []*IPSet
	portSetIdx   map[string]SetID
	portSets     []*PortSet
	ipPortSetIdx map[string]SetID
	ipPortSets   []*IPPortSet
	ifaceSetIdx  map[string]SetID
	ifaceSets    []*IfaceSet
}

// CompileSets compiles a SetsConfig into an immutable SetSnapshot.
func CompileSets(cfg SetsConfig) (*SetSnapshot, error) {
	snap := &SetSnapshot{}

	if len(cfg.IPSets) > 0 {
		snap.ipSetIdx = make(map[string]SetID, len(cfg.IPSets))
		snap.ipSets = make([]*IPSet, 0, len(cfg.IPSets))
		for _, name := range slices.Sorted(maps.Keys(cfg.IPSets)) {
			if name == "" {
				return nil, fmt.Errorf("ip_set name must not be empty")
			}
			s, err := NewIPSet(cfg.IPSets[name])
			if err != nil {
				return nil, fmt.Errorf("ip_set %q: %w", name, err)
			}
			snap.ipSetIdx[name] = SetID(len(snap.ipSets))
			snap.ipSets = append(snap.ipSets, s)
		}
	}

	if len(cfg.PortSets) > 0 {
		snap.portSetIdx = make(map[string]SetID, len(cfg.PortSets))
		snap.portSets = make([]*PortSet, 0, len(cfg.PortSets))
		for _, name := range slices.Sorted(maps.Keys(cfg.PortSets)) {
			if name == "" {
				return nil, fmt.Errorf("port_set name must not be empty")
			}
			s, err := NewPortSet(cfg.PortSets[name].Ports)
			if err != nil {
				return nil, fmt.Errorf("port_set %q: %w", name, err)
			}
			snap.portSetIdx[name] = SetID(len(snap.portSets))
			snap.portSets = append(snap.portSets, s)
		}
	}

	if len(cfg.IPPortSets) > 0 {
		snap.ipPortSetIdx = make(map[string]SetID, len(cfg.IPPortSets))
		snap.ipPortSets = make([]*IPPortSet, 0, len(cfg.IPPortSets))
		for _, name := range slices.Sorted(maps.Keys(cfg.IPPortSets)) {
			if name == "" {
				return nil, fmt.Errorf("ip_port_set name must not be empty")
			}
			s, err := NewIPPortSet(cfg.IPPortSets[name].Members)
			if err != nil {
				return nil, fmt.Errorf("ip_port_set %q: %w", name, err)
			}
			snap.ipPortSetIdx[name] = SetID(len(snap.ipPortSets))
			snap.ipPortSets = append(snap.ipPortSets, s)
		}
	}

	if len(cfg.IfaceSets) > 0 {
		snap.ifaceSetIdx = make(map[string]SetID, len(cfg.IfaceSets))
		snap.ifaceSets = make([]*IfaceSet, 0, len(cfg.IfaceSets))
		for _, name := range slices.Sorted(maps.Keys(cfg.IfaceSets)) {
			if name == "" {
				return nil, fmt.Errorf("iface_set name must not be empty")
			}
			s, err := NewIfaceSet(cfg.IfaceSets[name].Ifaces)
			if err != nil {
				return nil, fmt.Errorf("iface_set %q: %w", name, err)
			}
			snap.ifaceSetIdx[name] = SetID(len(snap.ifaceSets))
			snap.ifaceSets = append(snap.ifaceSets, s)
		}
	}

	return snap, nil
}

func (s *SetSnapshot) lookupIPSetID(name string) (SetID, bool) {
	if s == nil {
		return 0, false
	}
	id, ok := s.ipSetIdx[name]
	return id, ok
}

func (s *SetSnapshot) lookupPortSetID(name string) (SetID, bool) {
	if s == nil {
		return 0, false
	}
	id, ok := s.portSetIdx[name]
	return id, ok
}

func (s *SetSnapshot) lookupIPPortSetID(name string) (SetID, bool) {
	if s == nil {
		return 0, false
	}
	id, ok := s.ipPortSetIdx[name]
	return id, ok
}

func (s *SetSnapshot) lookupIfaceSetID(name string) (SetID, bool) {
	if s == nil {
		return 0, false
	}
	id, ok := s.ifaceSetIdx[name]
	return id, ok
}

func (s *SetSnapshot) matchAnyIPSet(ids []SetID, ip netip.Addr) bool {
	if s == nil {
		return false
	}
	for _, id := range ids {
		if int(id) < len(s.ipSets) && s.ipSets[id].Match(ip) {
			return true
		}
	}
	return false
}

func (s *SetSnapshot) matchAnyPortSet(ids []SetID, port uint16) bool {
	if s == nil {
		return false
	}
	for _, id := range ids {
		if int(id) < len(s.portSets) && s.portSets[id].Match(port) {
			return true
		}
	}
	return false
}

func (s *SetSnapshot) matchAnyIPPortSet(ids []SetID, ap netip.AddrPort) bool {
	if s == nil {
		return false
	}
	for _, id := range ids {
		if int(id) < len(s.ipPortSets) && s.ipPortSets[id].Match(ap) {
			return true
		}
	}
	return false
}

func (s *SetSnapshot) matchAnyIfaceSet(ids []SetID, iface string) bool {
	if s == nil {
		return false
	}
	for _, id := range ids {
		if int(id) < len(s.ifaceSets) && s.ifaceSets[id].Match(iface) {
			return true
		}
	}
	return false
}

// WithIPSet returns a shallow copy of the snapshot with the named IPSet
// replaced. Returns an error if name does not exist in the snapshot.
func (s *SetSnapshot) WithIPSet(name string, set *IPSet) (*SetSnapshot, error) {
	id, ok := s.lookupIPSetID(name)
	if !ok {
		return nil, fmt.Errorf("unknown ip_set %q", name)
	}
	cp := *s
	cp.ipSets = slices.Clone(s.ipSets)
	cp.ipSets[id] = set
	return &cp, nil
}

// WithPortSet returns a shallow copy of the snapshot with the named PortSet
// replaced. Returns an error if name does not exist in the snapshot.
func (s *SetSnapshot) WithPortSet(name string, set *PortSet) (*SetSnapshot, error) {
	id, ok := s.lookupPortSetID(name)
	if !ok {
		return nil, fmt.Errorf("unknown port_set %q", name)
	}
	cp := *s
	cp.portSets = slices.Clone(s.portSets)
	cp.portSets[id] = set
	return &cp, nil
}

// WithIPPortSet returns a shallow copy of the snapshot with the named IPPortSet
// replaced. Returns an error if name does not exist in the snapshot.
func (s *SetSnapshot) WithIPPortSet(name string, set *IPPortSet) (*SetSnapshot, error) {
	id, ok := s.lookupIPPortSetID(name)
	if !ok {
		return nil, fmt.Errorf("unknown ip_port_set %q", name)
	}
	cp := *s
	cp.ipPortSets = slices.Clone(s.ipPortSets)
	cp.ipPortSets[id] = set
	return &cp, nil
}

// WithIfaceSet returns a shallow copy of the snapshot with the named IfaceSet
// replaced. Returns an error if name does not exist in the snapshot.
func (s *SetSnapshot) WithIfaceSet(name string, set *IfaceSet) (*SetSnapshot, error) {
	id, ok := s.lookupIfaceSetID(name)
	if !ok {
		return nil, fmt.Errorf("unknown iface_set %q", name)
	}
	cp := *s
	cp.ifaceSets = slices.Clone(s.ifaceSets)
	cp.ifaceSets[id] = set
	return &cp, nil
}
