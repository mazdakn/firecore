package firecore

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mazdakn/firecore/selector"
)

// Proto represents an IP protocol number (0–255).
type Proto uint8

const (
	ProtoICMP   Proto = 1
	ProtoTCP    Proto = 6
	ProtoUDP    Proto = 17
	ProtoICMPv6 Proto = 58
)

// String returns the well-known protocol name or its numeric string.
func (p Proto) String() string {
	switch p {
	case ProtoICMP:
		return "icmp"
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoICMPv6:
		return "icmpv6"
	default:
		return strconv.Itoa(int(p))
	}
}

// ParseProto parses a protocol name ("tcp", "udp", "icmp", "icmpv6") or number
// (0..255).
func ParseProto(s string) (Proto, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return ProtoTCP, nil
	case "udp":
		return ProtoUDP, nil
	case "icmp":
		return ProtoICMP, nil
	case "icmpv6":
		return ProtoICMPv6, nil
	default:
		n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 8)
		if err != nil {
			return 0, fmt.Errorf("unknown protocol %q", s)
		}
		return Proto(n), nil
	}
}

// MarshalJSON encodes Proto as its canonical string name or numeric string.
func (p Proto) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}

// UnmarshalJSON decodes either a JSON string ("tcp", "6") or number (6).
func (p *Proto) UnmarshalJSON(data []byte) error {
	var num uint8
	if err := json.Unmarshal(data, &num); err == nil {
		*p = Proto(num)
		return nil
	}
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("protocol must be a string or uint8: %w", err)
	}
	parsed, err := ParseProto(raw)
	if err != nil {
		return err
	}
	*p = parsed
	return nil
}

// IPFlags represents IP header flags (IPv4 flags or IPv6 Fragment M flag).
type IPFlags uint8

const (
	IPFlagEvil IPFlags = 1 << iota
	IPFlagDF
	IPFlagMF
)

// String returns a canonical comma-separated flag list, or "none" when 0.
func (f IPFlags) String() string {
	if f == 0 {
		return "none"
	}
	var parts []string
	if f&IPFlagDF != 0 {
		parts = append(parts, "DF")
	}
	if f&IPFlagMF != 0 {
		parts = append(parts, "MF")
	}
	if f&IPFlagEvil != 0 {
		parts = append(parts, "EVIL")
	}
	return strings.Join(parts, ",")
}

// ParseIPFlags parses a comma-separated IP flag expression ("df", "mf",
// "evil", or "none").
func ParseIPFlags(s string) (IPFlags, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("ip flags must not be empty (supported: df, mf, evil, none)")
	}
	if strings.EqualFold(trimmed, "none") {
		return 0, nil
	}
	var out IPFlags
	for part := range strings.SplitSeq(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		switch tok {
		case "df":
			out |= IPFlagDF
		case "mf":
			out |= IPFlagMF
		case "evil":
			out |= IPFlagEvil
		case "none":
			return 0, fmt.Errorf("ip flags %q: \"none\" cannot be combined with other flags", s)
		default:
			return 0, fmt.Errorf("unknown ip flag %q (supported: df, mf, evil, none)", tok)
		}
	}
	return out, nil
}

// MarshalJSON encodes IPFlags as a canonical string.
func (f IPFlags) MarshalJSON() ([]byte, error) {
	return json.Marshal(f.String())
}

// UnmarshalJSON decodes a string flag expression into IPFlags.
func (f *IPFlags) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("ip flags must be a string: %w", err)
	}
	parsed, err := ParseIPFlags(raw)
	if err != nil {
		return err
	}
	*f = parsed
	return nil
}

// TCPFlags represents the 8-bit TCP control flags byte.
type TCPFlags uint8

const (
	TCPFlagFIN TCPFlags = 1 << iota // 0x01
	TCPFlagSYN                      // 0x02
	TCPFlagRST                      // 0x04
	TCPFlagPSH                      // 0x08
	TCPFlagACK                      // 0x10
	TCPFlagURG                      // 0x20
	TCPFlagECE                      // 0x40
	TCPFlagCWR                      // 0x80
)

// String returns a canonical comma-separated flag list, or "none" when 0.
func (f TCPFlags) String() string {
	if f == 0 {
		return "none"
	}
	var parts []string
	if f&TCPFlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if f&TCPFlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if f&TCPFlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if f&TCPFlagRST != 0 {
		parts = append(parts, "RST")
	}
	if f&TCPFlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if f&TCPFlagURG != 0 {
		parts = append(parts, "URG")
	}
	if f&TCPFlagECE != 0 {
		parts = append(parts, "ECE")
	}
	if f&TCPFlagCWR != 0 {
		parts = append(parts, "CWR")
	}
	return strings.Join(parts, ",")
}

// ParseTCPFlags parses a comma-separated TCP flag expression ("fin", "syn",
// "rst", "psh", "ack", "urg", "ece", "cwr", or "none").
func ParseTCPFlags(s string) (TCPFlags, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, fmt.Errorf("tcp flags must not be empty (supported: fin, syn, rst, psh, ack, urg, ece, cwr, none)")
	}
	if strings.EqualFold(trimmed, "none") {
		return 0, nil
	}
	var out TCPFlags
	for part := range strings.SplitSeq(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		switch tok {
		case "fin":
			out |= TCPFlagFIN
		case "syn":
			out |= TCPFlagSYN
		case "rst":
			out |= TCPFlagRST
		case "psh":
			out |= TCPFlagPSH
		case "ack":
			out |= TCPFlagACK
		case "urg":
			out |= TCPFlagURG
		case "ece":
			out |= TCPFlagECE
		case "cwr":
			out |= TCPFlagCWR
		case "none":
			return 0, fmt.Errorf("tcp flags %q: \"none\" cannot be combined with other flags", s)
		default:
			return 0, fmt.Errorf("unknown tcp flag %q (supported: fin, syn, rst, psh, ack, urg, ece, cwr, none)", tok)
		}
	}
	return out, nil
}

// MarshalJSON encodes TCPFlags as a canonical string.
func (f TCPFlags) MarshalJSON() ([]byte, error) {
	return json.Marshal(f.String())
}

// UnmarshalJSON decodes a string flag expression into TCPFlags.
func (f *TCPFlags) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("tcp flags must be a string: %w", err)
	}
	parsed, err := ParseTCPFlags(raw)
	if err != nil {
		return err
	}
	*f = parsed
	return nil
}

// FlowState represents the connection tracking lifecycle state of a flow.
type FlowState uint8

const (
	FlowStateNew FlowState = iota
	FlowStateEstablished
	FlowStateClosing
	FlowStateClosed
)

// String returns the canonical lowercase state name.
func (s FlowState) String() string {
	switch s {
	case FlowStateNew:
		return "new"
	case FlowStateEstablished:
		return "established"
	case FlowStateClosing:
		return "closing"
	case FlowStateClosed:
		return "closed"
	default:
		return fmt.Sprintf("flow_state(%d)", s)
	}
}

// ParseFlowState parses a flow state ("new", "established", "closing", "closed").
func ParseFlowState(s string) (FlowState, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "new":
		return FlowStateNew, nil
	case "established":
		return FlowStateEstablished, nil
	case "closing":
		return FlowStateClosing, nil
	case "closed":
		return FlowStateClosed, nil
	default:
		return FlowStateNew, fmt.Errorf("unknown flow state %q (supported: new, established, closing, closed)", s)
	}
}

// MarshalJSON encodes FlowState as a JSON string.
func (s FlowState) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// UnmarshalJSON decodes a JSON string into FlowState.
func (s *FlowState) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("flow state must be a string: %w", err)
	}
	parsed, err := ParseFlowState(raw)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// FlowDirection indicates whether a packet is travelling forward (initiator to
// responder) or reverse within a tracked flow.
type FlowDirection uint8

const (
	FlowDirForward FlowDirection = iota
	FlowDirReverse
)

// String returns the canonical flow direction name.
func (d FlowDirection) String() string {
	switch d {
	case FlowDirForward:
		return "forward"
	case FlowDirReverse:
		return "reverse"
	default:
		return fmt.Sprintf("flow_direction(%d)", d)
	}
}

// ParseFlowDirection parses a flow direction ("forward"/"fwd" or "reverse"/"rev").
func ParseFlowDirection(s string) (FlowDirection, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "forward", "fwd":
		return FlowDirForward, nil
	case "reverse", "rev":
		return FlowDirReverse, nil
	default:
		return FlowDirForward, fmt.Errorf("unknown flow direction %q (supported: forward, reverse)", s)
	}
}

// MarshalJSON encodes FlowDirection as a JSON string.
func (d FlowDirection) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// UnmarshalJSON decodes a JSON string into FlowDirection.
func (d *FlowDirection) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("flow direction must be a string: %w", err)
	}
	parsed, err := ParseFlowDirection(raw)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// MetaGetter retrieves packet metadata values by key. Existing pointer types
// (such as darkoob's *packet.Packet) satisfy this directly without wrapping.
type MetaGetter interface {
	GetMeta(key string) (any, bool)
}

// MetaMatcher evaluates a predicate against a flow metadata value without
// cloning or closure allocations. Passing a package-level equality function
// (such as metaEqual) keeps interface dispatch at 0 allocs/op.
type MetaMatcher interface {
	MatchMeta(key string, want any, eq func(got, want any) bool) bool
}

// LabelLookup resolves endpoint labels during selector matching.
type LabelLookup = selector.Lookup

// MapLabels adapts a map[string]string into a LabelLookup.
type MapLabels = selector.Map

// MapMeta adapts a map[string]any into both MetaGetter and MetaMatcher.
type MapMeta map[string]any

// GetMeta implements MetaGetter.
func (m MapMeta) GetMeta(key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	v, ok := m[key]
	return v, ok
}

// MatchMeta implements MetaMatcher.
func (m MapMeta) MatchMeta(key string, want any, eq func(got, want any) bool) bool {
	if m == nil || key == "" {
		return false
	}
	v, ok := m[key]
	if !ok {
		return false
	}
	return eq == nil || eq(v, want)
}

// Packet is the flat, stack-allocatable evaluation input for firecore.
//
// Callers in high-throughput data planes populate Packet on the stack and pass
// &pkt to Engine.EvaluateFast or Rule.Match for zero-allocation evaluation.
type Packet struct {
	Name string

	Src   netip.AddrPort
	Dst   netip.AddrPort
	Proto Proto
	Size  uint32

	IngressIface string
	EgressIface  string

	// Direction indicates policy evaluation direction (ingress/egress/any).
	Direction Direction

	// Decoded L3/L4 wire header attributes.
	HasIP      bool
	IPFlags    IPFlags
	IPFragment bool
	HasTCP     bool
	TCPFlags   TCPFlags
	HasICMP    bool
	ICMPType   uint8
	ICMPCode   uint8

	// Connection-tracking / flow state attributes.
	HasFlow       bool
	FlowState     FlowState
	FlowDirection FlowDirection

	// Payload and extensible metadata.
	Payload  []byte
	Meta     MetaGetter
	FlowMeta MetaMatcher

	// Endpoint label views for selector-based policies (e.g., K8s / Calico).
	SrcLabels    LabelLookup
	DstLabels    LabelLookup
	TargetLabels LabelLookup
}

// PacketSpec is the JSON-serializable representation of a Packet for CLI tools,
// test fixtures, and simulation APIs.
type PacketSpec struct {
	Name          string            `json:"name,omitempty"`
	Src           string            `json:"src,omitempty"`
	Dst           string            `json:"dst,omitempty"`
	Proto         Proto             `json:"proto,omitempty"`
	Size          uint32            `json:"size,omitempty"`
	IngressIface  string            `json:"ingress_iface,omitempty"`
	EgressIface   string            `json:"egress_iface,omitempty"`
	Direction     Direction         `json:"direction,omitempty"`
	IPFlags       *IPFlags          `json:"ip_flags,omitempty"`
	IPFragment    *bool             `json:"ip_fragment,omitempty"`
	TCPFlags      *TCPFlags         `json:"tcp_flags,omitempty"`
	ICMPType      *uint8            `json:"icmp_type,omitempty"`
	ICMPCode      *uint8            `json:"icmp_code,omitempty"`
	FlowState     *FlowState        `json:"flow_state,omitempty"`
	FlowDirection *FlowDirection    `json:"flow_direction,omitempty"`
	Payload       string            `json:"payload,omitempty"`
	PayloadHex    string            `json:"payload_hex,omitempty"`
	Meta          map[string]any    `json:"meta,omitempty"`
	FlowMeta      map[string]any    `json:"flow_meta,omitempty"`
	SrcLabels     map[string]string `json:"src_labels,omitempty"`
	DstLabels     map[string]string `json:"dst_labels,omitempty"`
	TargetLabels  map[string]string `json:"target_labels,omitempty"`
}

// ToPacket converts a PacketSpec into an evaluable Packet.
func (s PacketSpec) ToPacket() (Packet, error) {
	if err := s.Direction.Validate(); err != nil {
		return Packet{}, err
	}
	pkt := Packet{
		Name:         s.Name,
		Proto:        s.Proto,
		Size:         s.Size,
		IngressIface: s.IngressIface,
		EgressIface:  s.EgressIface,
		Direction:    s.Direction,
	}
	if s.Src != "" {
		ap, err := parseEndpointAddr(s.Src)
		if err != nil {
			return Packet{}, fmt.Errorf("invalid src %q: %w", s.Src, err)
		}
		pkt.Src = ap
	}
	if s.Dst != "" {
		ap, err := parseEndpointAddr(s.Dst)
		if err != nil {
			return Packet{}, fmt.Errorf("invalid dst %q: %w", s.Dst, err)
		}
		pkt.Dst = ap
	}
	if s.IPFlags != nil {
		pkt.HasIP = true
		pkt.IPFlags = *s.IPFlags
	}
	if s.IPFragment != nil {
		pkt.HasIP = true
		pkt.IPFragment = *s.IPFragment
	}
	if s.TCPFlags != nil {
		pkt.HasTCP = true
		pkt.TCPFlags = *s.TCPFlags
	}
	if s.ICMPType != nil || s.ICMPCode != nil {
		pkt.HasICMP = true
		if s.ICMPType != nil {
			pkt.ICMPType = *s.ICMPType
		}
		if s.ICMPCode != nil {
			pkt.ICMPCode = *s.ICMPCode
		}
	}
	if s.FlowState != nil || s.FlowDirection != nil || len(s.FlowMeta) > 0 {
		pkt.HasFlow = true
		if s.FlowState != nil {
			pkt.FlowState = *s.FlowState
		}
		if s.FlowDirection != nil {
			pkt.FlowDirection = *s.FlowDirection
		}
	}
	if s.Payload != "" && s.PayloadHex != "" {
		return Packet{}, fmt.Errorf("payload and payload_hex are mutually exclusive")
	}
	if s.PayloadHex != "" {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s.PayloadHex), "0x"))
		if err != nil {
			return Packet{}, fmt.Errorf("invalid payload_hex: %w", err)
		}
		pkt.Payload = raw
	} else if s.Payload != "" {
		pkt.Payload = []byte(s.Payload)
	}
	if pkt.Size == 0 && len(pkt.Payload) > 0 {
		pkt.Size = uint32(len(pkt.Payload))
	}
	if len(s.Meta) > 0 {
		pkt.Meta = MapMeta(s.Meta)
	}
	if len(s.FlowMeta) > 0 {
		pkt.FlowMeta = MapMeta(s.FlowMeta)
	}
	if len(s.SrcLabels) > 0 {
		pkt.SrcLabels = MapLabels(s.SrcLabels)
	}
	if len(s.DstLabels) > 0 {
		pkt.DstLabels = MapLabels(s.DstLabels)
	}
	if len(s.TargetLabels) > 0 {
		pkt.TargetLabels = MapLabels(s.TargetLabels)
	} else if s.Direction == DirectionIngress && len(s.DstLabels) > 0 {
		pkt.TargetLabels = pkt.DstLabels
	} else if s.Direction == DirectionEgress && len(s.SrcLabels) > 0 {
		pkt.TargetLabels = pkt.SrcLabels
	}
	return pkt, nil
}

// parseEndpointAddr accepts either "ip:port" (IPv4 or [IPv6]:port) or a bare
// IP address (which gets port 0).
func parseEndpointAddr(raw string) (netip.AddrPort, error) {
	trimmed := strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return netip.AddrPortFrom(normalizeAddr(ap.Addr()), ap.Port()), nil
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return netip.AddrPortFrom(normalizeAddr(addr), 0), nil
	}
	return netip.AddrPort{}, fmt.Errorf("expected ip:port or ip")
}
