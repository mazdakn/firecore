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

// IPSetConfig defines an immutable set of included IPs/CIDRs with optional
// excluded IPs/CIDRs (e.g., Kubernetes ipBlock.except).
type IPSetConfig struct {
	Include []string `json:"include,omitempty"`
	Except  []string `json:"except,omitempty"`
}

// IPSet is an immutable, lock-free IP/CIDR matcher supporting exclusions and
// exact canonical interval set algebra for static analysis.
type IPSet struct {
	v4         []v4Range
	v6         []v6Range
	includePfx []netip.Prefix
	exceptPfx  []netip.Prefix
}

// NewIPSet compiles an IPSet from included and optional excluded IP/CIDR entries.
func NewIPSet(cfg IPSetConfig) (*IPSet, error) {
	if len(cfg.Include) == 0 && len(cfg.Except) == 0 {
		return &IPSet{}, nil
	}
	incV4, incV6, incPfx, err := parsePrefixesToRanges(cfg.Include)
	if err != nil {
		return nil, err
	}
	excV4, excV6, excPfx, err := parsePrefixesToRanges(cfg.Except)
	if err != nil {
		return nil, err
	}
	return &IPSet{
		v4:         diffV4Ranges(mergeV4Ranges(incV4), mergeV4Ranges(excV4)),
		v6:         diffV6Ranges(mergeV6Ranges(incV6), mergeV6Ranges(excV6)),
		includePfx: incPfx,
		exceptPfx:  excPfx,
	}, nil
}

func parsePrefixesToRanges(entries []string) ([]v4Range, []v6Range, []netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, nil, nil, nil
	}
	var (
		v4   []v4Range
		v6   []v6Range
		pfxs = make([]netip.Prefix, 0, len(entries))
	)
	for _, raw := range entries {
		p, err := parseCIDROrIP(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		pfxs = append(pfxs, p)
		if p.Addr().Is4() {
			v4 = append(v4, prefixToV4Range(p))
		} else {
			v6 = append(v6, prefixToV6Range(p))
		}
	}
	return v4, v6, pfxs, nil
}

// AllIPv4 returns an IPSet matching the entire IPv4 space (0.0.0.0/0).
func AllIPv4() *IPSet {
	return &IPSet{v4: []v4Range{{lo: 0, hi: ^uint32(0)}}}
}

// AllIPv6 returns an IPSet matching the entire IPv6 space (::/0).
func AllIPv6() *IPSet {
	return &IPSet{v6: []v6Range{{lo: u128{}, hi: u128Max}}}
}

// AllIPs returns an IPSet matching both 0.0.0.0/0 and ::/0.
func AllIPs() *IPSet {
	return &IPSet{
		v4: []v4Range{{lo: 0, hi: ^uint32(0)}},
		v6: []v6Range{{lo: u128{}, hi: u128Max}},
	}
}

// Match reports whether ip is in Include and not in Except.
func (s *IPSet) Match(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() {
		return false
	}
	ip = normalizeAddr(ip)
	if ip.Is4() {
		return len(s.v4) > 0 && matchV4Ranges(s.v4, addrToU32(ip))
	}
	return len(s.v6) > 0 && matchV6Ranges(s.v6, addrToU128(ip))
}

// IsEmpty reports whether the effective set matches no IP addresses.
func (s *IPSet) IsEmpty() bool {
	return s == nil || (len(s.v4) == 0 && len(s.v6) == 0)
}

// HasV4 reports whether the set matches at least one IPv4 address.
func (s *IPSet) HasV4() bool { return s != nil && len(s.v4) > 0 }

// HasV6 reports whether the set matches at least one IPv6 address.
func (s *IPSet) HasV6() bool { return s != nil && len(s.v6) > 0 }

// CoversAllV4 reports whether the set covers the entire IPv4 space (0.0.0.0/0).
func (s *IPSet) CoversAllV4() bool {
	return s != nil && len(s.v4) == 1 && s.v4[0].lo == 0 && s.v4[0].hi == ^uint32(0)
}

// CoversAllV6 reports whether the set covers the entire IPv6 space (::/0).
func (s *IPSet) CoversAllV6() bool {
	return s != nil && len(s.v6) == 1 && s.v6[0].lo == (u128{}) && s.v6[0].hi == u128Max
}

// IsAll reports whether the set covers both all IPv4 and all IPv6 addresses.
func (s *IPSet) IsAll() bool {
	return s.CoversAllV4() && s.CoversAllV6()
}

// ContainsPrefix reports whether every address in p is matched by s.
func (s *IPSet) ContainsPrefix(p netip.Prefix) bool {
	if s == nil || !p.IsValid() {
		return false
	}
	p = normalizePrefix(p)
	if p.Addr().Is4() {
		return subsetV4Ranges([]v4Range{prefixToV4Range(p)}, s.v4)
	}
	return subsetV6Ranges([]v6Range{prefixToV6Range(p)}, s.v6)
}

// Overlaps reports whether s and other share at least one IP address.
func (s *IPSet) Overlaps(other *IPSet) bool {
	if s == nil || other == nil {
		return false
	}
	return overlapsV4Ranges(s.v4, other.v4) || overlapsV6Ranges(s.v6, other.v6)
}

// SubsetOf reports whether every IP matched by s is also matched by other.
func (s *IPSet) SubsetOf(other *IPSet) bool {
	if s.IsEmpty() {
		return true
	}
	if other.IsEmpty() {
		return false
	}
	return subsetV4Ranges(s.v4, other.v4) && subsetV6Ranges(s.v6, other.v6)
}

// Equal reports whether s and other match the exact same set of IPs.
func (s *IPSet) Equal(other *IPSet) bool {
	var sv4, ov4 []v4Range
	var sv6, ov6 []v6Range
	if s != nil {
		sv4, sv6 = s.v4, s.v6
	}
	if other != nil {
		ov4, ov6 = other.v4, other.v6
	}
	return slices.Equal(sv4, ov4) && slices.Equal(sv6, ov6)
}

// Union returns a new IPSet containing all IPs matched by either s or other.
func (s *IPSet) Union(other *IPSet) *IPSet {
	var v4 []v4Range
	var v6 []v6Range
	if s != nil {
		v4 = append(v4, s.v4...)
		v6 = append(v6, s.v6...)
	}
	if other != nil {
		v4 = append(v4, other.v4...)
		v6 = append(v6, other.v6...)
	}
	return &IPSet{
		v4: mergeV4Ranges(v4),
		v6: mergeV6Ranges(v6),
	}
}

// Intersect returns a new IPSet containing all IPs matched by both s and other.
func (s *IPSet) Intersect(other *IPSet) *IPSet {
	if s.IsEmpty() || other.IsEmpty() {
		return &IPSet{}
	}
	return &IPSet{
		v4: intersectV4Ranges(s.v4, other.v4),
		v6: intersectV6Ranges(s.v6, other.v6),
	}
}

// Difference returns a new IPSet containing IPs matched by s but not by other.
func (s *IPSet) Difference(other *IPSet) *IPSet {
	if s.IsEmpty() {
		return &IPSet{}
	}
	if other.IsEmpty() {
		return &IPSet{v4: slices.Clone(s.v4), v6: slices.Clone(s.v6)}
	}
	return &IPSet{
		v4: diffV4Ranges(s.v4, other.v4),
		v6: diffV6Ranges(s.v6, other.v6),
	}
}

// Prefixes returns the canonical minimal list of CIDR prefixes equivalent to s.
func (s *IPSet) Prefixes() []netip.Prefix {
	if s.IsEmpty() {
		return nil
	}
	var out []netip.Prefix
	for _, r := range s.v4 {
		out = v4RangeToPrefixes(r, out)
	}
	for _, r := range s.v6 {
		out = v6RangeToPrefixes(r, out)
	}
	return out
}

// IncludePrefixes returns a copy of the original normalized include prefixes.
func (s *IPSet) IncludePrefixes() []netip.Prefix {
	if s == nil || len(s.includePfx) == 0 {
		return nil
	}
	return slices.Clone(s.includePfx)
}

// ExceptPrefixes returns a copy of the original normalized except prefixes.
func (s *IPSet) ExceptPrefixes() []netip.Prefix {
	if s == nil || len(s.exceptPfx) == 0 {
		return nil
	}
	return slices.Clone(s.exceptPfx)
}

// PortSetConfig defines a set of exact ports and inclusive port ranges.
type PortSetConfig struct {
	Ports []PortRange `json:"ports,omitempty"`
}

// PortSet is an immutable, lock-free port matcher backed by canonical merged
// inclusive port intervals.
type PortSet struct {
	ranges []PortRange
}

// NewPortSet compiles a PortSet from PortRange entries.
func NewPortSet(ports []PortRange) (*PortSet, error) {
	if len(ports) == 0 {
		return &PortSet{}, nil
	}
	for _, pr := range ports {
		if pr.End < pr.Start {
			return nil, fmt.Errorf("invalid port range %d-%d: end must be >= start", pr.Start, pr.End)
		}
	}
	return &PortSet{ranges: mergePortRanges(ports)}, nil
}

// AllPorts returns a PortSet covering all ports 0-65535.
func AllPorts() *PortSet {
	return &PortSet{ranges: []PortRange{{Start: 0, End: 65535}}}
}

// AllNonZeroPorts returns a PortSet covering all active L4 ports 1-65535.
func AllNonZeroPorts() *PortSet {
	return &PortSet{ranges: []PortRange{{Start: 1, End: 65535}}}
}

// Match reports whether port matches any exact port or port range in the set.
func (p *PortSet) Match(port uint16) bool {
	if p == nil || len(p.ranges) == 0 {
		return false
	}
	return matchPortRanges(p.ranges, port)
}

// IsEmpty reports whether the PortSet matches no ports.
func (p *PortSet) IsEmpty() bool {
	return p == nil || len(p.ranges) == 0
}

// IsAll reports whether the PortSet covers all 65536 port numbers (0-65535).
func (p *PortSet) IsAll() bool {
	return p != nil && len(p.ranges) == 1 && p.ranges[0].Start == 0 && p.ranges[0].End == 65535
}

// Count returns the total number of distinct port numbers matched by p.
func (p *PortSet) Count() int {
	if p == nil {
		return 0
	}
	total := 0
	for _, r := range p.ranges {
		total += int(r.End) - int(r.Start) + 1
	}
	return total
}

// Ranges returns a copy of the canonical sorted, merged port ranges.
func (p *PortSet) Ranges() []PortRange {
	if p == nil || len(p.ranges) == 0 {
		return nil
	}
	return slices.Clone(p.ranges)
}

// Overlaps reports whether p and other share at least one port.
func (p *PortSet) Overlaps(other *PortSet) bool {
	if p.IsEmpty() || other.IsEmpty() {
		return false
	}
	return overlapsPortRanges(p.ranges, other.ranges)
}

// SubsetOf reports whether every port in p is also in other.
func (p *PortSet) SubsetOf(other *PortSet) bool {
	if p.IsEmpty() {
		return true
	}
	if other.IsEmpty() {
		return false
	}
	return subsetPortRanges(p.ranges, other.ranges)
}

// Equal reports whether p and other match the exact same set of ports.
func (p *PortSet) Equal(other *PortSet) bool {
	var pr, or []PortRange
	if p != nil {
		pr = p.ranges
	}
	if other != nil {
		or = other.ranges
	}
	return slices.Equal(pr, or)
}

// Union returns a new PortSet containing ports in either p or other.
func (p *PortSet) Union(other *PortSet) *PortSet {
	var all []PortRange
	if p != nil {
		all = append(all, p.ranges...)
	}
	if other != nil {
		all = append(all, other.ranges...)
	}
	return &PortSet{ranges: mergePortRanges(all)}
}

// Intersect returns a new PortSet containing ports in both p and other.
func (p *PortSet) Intersect(other *PortSet) *PortSet {
	if p.IsEmpty() || other.IsEmpty() {
		return &PortSet{}
	}
	return &PortSet{ranges: intersectPortRanges(p.ranges, other.ranges)}
}

// Difference returns a new PortSet containing ports in p but not in other.
func (p *PortSet) Difference(other *PortSet) *PortSet {
	if p.IsEmpty() {
		return &PortSet{}
	}
	if other.IsEmpty() {
		return &PortSet{ranges: slices.Clone(p.ranges)}
	}
	return &PortSet{ranges: diffPortRanges(p.ranges, other.ranges)}
}

// IPPortSetConfig defines a set of "ip:port" or "cidr,port-range" members.
type IPPortSetConfig struct {
	Members []string `json:"members,omitempty"`
}

// IPPortMember represents a normalized (CIDR, PortRange) member of an IPPortSet.
type IPPortMember struct {
	Net   netip.Prefix
	Ports PortRange
}

func (m IPPortMember) isExact() bool {
	return m.Net.IsSingleIP() && m.Ports.IsSingle()
}

// IPPortSet is an immutable set of exact ip:port pairs and CIDR/port-range
// members.
type IPPortSet struct {
	exact   map[netip.AddrPort]struct{}
	members []IPPortMember
	all     []IPPortMember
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
		if !slices.Contains(s.all, m) {
			s.all = append(s.all, m)
		}
		if m.isExact() {
			if s.exact == nil {
				s.exact = make(map[netip.AddrPort]struct{})
			}
			s.exact[netip.AddrPortFrom(m.Net.Addr(), m.Ports.Start)] = struct{}{}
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
		if m.Net.Contains(ip) && m.Ports.Contains(p) {
			return true
		}
	}
	return false
}

// IsEmpty reports whether the IPPortSet has no members.
func (s *IPPortSet) IsEmpty() bool {
	return s == nil || len(s.all) == 0
}

// Members returns a copy of all normalized (Net, Ports) members in s.
func (s *IPPortSet) Members() []IPPortMember {
	if s == nil || len(s.all) == 0 {
		return nil
	}
	return slices.Clone(s.all)
}

// Overlaps reports whether s and other share at least one (IP, port) pair.
func (s *IPPortSet) Overlaps(other *IPPortSet) bool {
	if s.IsEmpty() || other.IsEmpty() {
		return false
	}
	for _, a := range s.all {
		for _, b := range other.all {
			if a.Ports.Start <= b.Ports.End && b.Ports.Start <= a.Ports.End && a.Net.Overlaps(b.Net) {
				return true
			}
		}
	}
	return false
}

// SubsetOf reports whether every (IP, port) member in s is covered by other.
func (s *IPPortSet) SubsetOf(other *IPPortSet) bool {
	if s.IsEmpty() {
		return true
	}
	if other.IsEmpty() {
		return false
	}
	for _, a := range s.all {
		aIP := prefixToIPSet(a.Net)
		aPorts := &PortSet{ranges: []PortRange{a.Ports}}
		// Collect all members in other whose Net covers a.Net, and check if
		// their port union covers a.Ports (sound and exact for single-member
		// containment and multi-member port unions).
		coveredPorts := &PortSet{}
		exactCovered := false
		for _, b := range other.all {
			bIP := prefixToIPSet(b.Net)
			if aIP.SubsetOf(bIP) {
				coveredPorts = coveredPorts.Union(&PortSet{ranges: []PortRange{b.Ports}})
				if aPorts.SubsetOf(coveredPorts) {
					exactCovered = true
					break
				}
			}
		}
		if !exactCovered {
			// Also check if multiple members in other cover a.Net for all of a.Ports.
			coveredIPs := &IPSet{}
			for _, b := range other.all {
				if a.Ports.Start >= b.Ports.Start && a.Ports.End <= b.Ports.End {
					coveredIPs = coveredIPs.Union(prefixToIPSet(b.Net))
					if aIP.SubsetOf(coveredIPs) {
						exactCovered = true
						break
					}
				}
			}
		}
		if !exactCovered {
			return false
		}
	}
	return true
}

func prefixToIPSet(p netip.Prefix) *IPSet {
	p = normalizePrefix(p)
	if p.Addr().Is4() {
		return &IPSet{v4: []v4Range{prefixToV4Range(p)}}
	}
	return &IPSet{v6: []v6Range{prefixToV6Range(p)}}
}

func parseIPPortMember(v string) (IPPortMember, error) {
	ipExpr, portExpr, ok := strings.Cut(v, ",")
	if !ok {
		if ap, err := netip.ParseAddrPort(strings.TrimSpace(v)); err == nil {
			addr := normalizeAddr(ap.Addr())
			p := ap.Port()
			return IPPortMember{
				Net:   netip.PrefixFrom(addr, addr.BitLen()),
				Ports: PortRange{Start: p, End: p},
			}, nil
		}
		return IPPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	if strings.Contains(portExpr, ",") {
		return IPPortMember{}, fmt.Errorf("invalid ipport member %q: expected format ip-or-cidr,port", v)
	}
	ipnet, err := parseCIDROrIP(ipExpr)
	if err != nil {
		return IPPortMember{}, fmt.Errorf("invalid ip in %q: %w", v, err)
	}
	pr, err := ParsePortRange(portExpr)
	if err != nil {
		return IPPortMember{}, fmt.Errorf("invalid port in %q: %w", v, err)
	}
	return IPPortMember{Net: ipnet, Ports: pr}, nil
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

// IsEmpty reports whether the IfaceSet matches no interfaces.
func (s *IfaceSet) IsEmpty() bool {
	return s == nil || len(s.names) == 0
}

// Names returns the sorted list of interface names in s.
func (s *IfaceSet) Names() []string {
	if s.IsEmpty() {
		return nil
	}
	return slices.Sorted(maps.Keys(s.names))
}

// Overlaps reports whether s and other share at least one interface name.
func (s *IfaceSet) Overlaps(other *IfaceSet) bool {
	if s.IsEmpty() || other.IsEmpty() {
		return false
	}
	for k := range s.names {
		if _, ok := other.names[k]; ok {
			return true
		}
	}
	return false
}

// SubsetOf reports whether every interface in s is also in other.
func (s *IfaceSet) SubsetOf(other *IfaceSet) bool {
	if s.IsEmpty() {
		return true
	}
	if other.IsEmpty() {
		return false
	}
	for k := range s.names {
		if _, ok := other.names[k]; !ok {
			return false
		}
	}
	return true
}

// Equal reports whether s and other contain the exact same interface names.
func (s *IfaceSet) Equal(other *IfaceSet) bool {
	return s.SubsetOf(other) && other.SubsetOf(s)
}

// Union returns a new IfaceSet containing interfaces in either s or other.
func (s *IfaceSet) Union(other *IfaceSet) *IfaceSet {
	m := make(map[string]struct{})
	if s != nil {
		for k := range s.names {
			m[k] = struct{}{}
		}
	}
	if other != nil {
		for k := range other.names {
			m[k] = struct{}{}
		}
	}
	if len(m) == 0 {
		return &IfaceSet{}
	}
	return &IfaceSet{names: m}
}

// Intersect returns a new IfaceSet containing interfaces in both s and other.
func (s *IfaceSet) Intersect(other *IfaceSet) *IfaceSet {
	if s.IsEmpty() || other.IsEmpty() {
		return &IfaceSet{}
	}
	m := make(map[string]struct{})
	for k := range s.names {
		if _, ok := other.names[k]; ok {
			m[k] = struct{}{}
		}
	}
	if len(m) == 0 {
		return &IfaceSet{}
	}
	return &IfaceSet{names: m}
}

// Difference returns a new IfaceSet containing interfaces in s but not in other.
func (s *IfaceSet) Difference(other *IfaceSet) *IfaceSet {
	if s.IsEmpty() {
		return &IfaceSet{}
	}
	m := make(map[string]struct{})
	for k := range s.names {
		if other == nil {
			m[k] = struct{}{}
		} else if _, ok := other.names[k]; !ok {
			m[k] = struct{}{}
		}
	}
	if len(m) == 0 {
		return &IfaceSet{}
	}
	return &IfaceSet{names: m}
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

// IPSet returns the compiled IPSet for name, if present.
func (s *SetSnapshot) IPSet(name string) (*IPSet, bool) {
	id, ok := s.lookupIPSetID(name)
	if !ok || int(id) >= len(s.ipSets) {
		return nil, false
	}
	return s.ipSets[id], true
}

// IPSetNames returns the sorted names of all IPSets in s.
func (s *SetSnapshot) IPSetNames() []string {
	if s == nil || len(s.ipSetIdx) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(s.ipSetIdx))
}

// PortSet returns the compiled PortSet for name, if present.
func (s *SetSnapshot) PortSet(name string) (*PortSet, bool) {
	id, ok := s.lookupPortSetID(name)
	if !ok || int(id) >= len(s.portSets) {
		return nil, false
	}
	return s.portSets[id], true
}

// PortSetNames returns the sorted names of all PortSets in s.
func (s *SetSnapshot) PortSetNames() []string {
	if s == nil || len(s.portSetIdx) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(s.portSetIdx))
}

// IPPortSet returns the compiled IPPortSet for name, if present.
func (s *SetSnapshot) IPPortSet(name string) (*IPPortSet, bool) {
	id, ok := s.lookupIPPortSetID(name)
	if !ok || int(id) >= len(s.ipPortSets) {
		return nil, false
	}
	return s.ipPortSets[id], true
}

// IPPortSetNames returns the sorted names of all IPPortSets in s.
func (s *SetSnapshot) IPPortSetNames() []string {
	if s == nil || len(s.ipPortSetIdx) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(s.ipPortSetIdx))
}

// IfaceSet returns the compiled IfaceSet for name, if present.
func (s *SetSnapshot) IfaceSet(name string) (*IfaceSet, bool) {
	id, ok := s.lookupIfaceSetID(name)
	if !ok || int(id) >= len(s.ifaceSets) {
		return nil, false
	}
	return s.ifaceSets[id], true
}

// IfaceSetNames returns the sorted names of all IfaceSets in s.
func (s *SetSnapshot) IfaceSetNames() []string {
	if s == nil || len(s.ifaceSetIdx) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(s.ifaceSetIdx))
}
