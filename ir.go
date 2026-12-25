package firecore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
)

// IRVersionV1 is the current Standard IR JSON schema version.
const IRVersionV1 = "v1"

// SourceRef records optional provenance metadata identifying the external
// policy object (e.g., Kubernetes NetworkPolicy, Calico Policy, or darkoob
// rule) from which a Tier, Policy, or Rule originated.
type SourceRef struct {
	Model       string            `json:"model,omitempty"`
	Namespace   string            `json:"namespace,omitempty"`
	Name        string            `json:"name,omitempty"`
	Section     string            `json:"section,omitempty"`
	Index       int               `json:"index,omitempty"`
	File        string            `json:"file,omitempty"`
	Line        int               `json:"line,omitempty"`
	Column      int               `json:"column,omitempty"`
	Path        string            `json:"path,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Clone returns a deep copy of s, or nil if s is nil.
func (s *SourceRef) Clone() *SourceRef {
	if s == nil {
		return nil
	}
	cp := *s
	if len(s.Annotations) > 0 {
		cp.Annotations = maps.Clone(s.Annotations)
	}
	return &cp
}

// EndpointMatch holds match criteria for a single packet endpoint (source or
// destination). All specified fields are ANDed; values within a slice are ORed.
// Every Not* field is independently negated and ANDed with the remaining
// criteria.
type EndpointMatch struct {
	Nets          []string    `json:"nets,omitempty"`
	ExceptNets    []string    `json:"except_nets,omitempty"`
	NotNets       []string    `json:"not_nets,omitempty"`
	IPSets        []string    `json:"ip_sets,omitempty"`
	NotIPSets     []string    `json:"not_ip_sets,omitempty"`
	Ports         []PortRange `json:"ports,omitempty"`
	NotPorts      []PortRange `json:"not_ports,omitempty"`
	PortSets      []string    `json:"port_sets,omitempty"`
	NotPortSets   []string    `json:"not_port_sets,omitempty"`
	AddrPorts     []string    `json:"addr_ports,omitempty"`
	NotAddrPorts  []string    `json:"not_addr_ports,omitempty"`
	IPPortSets    []string    `json:"ip_port_sets,omitempty"`
	NotIPPortSets []string    `json:"not_ip_port_sets,omitempty"`
	Ifaces        []string    `json:"ifaces,omitempty"`
	NotIfaces     []string    `json:"not_ifaces,omitempty"`
	IfaceSets     []string    `json:"iface_sets,omitempty"`
	NotIfaceSets  []string    `json:"not_iface_sets,omitempty"`
	Selector      string      `json:"selector,omitempty"`
	NotSelector   string      `json:"not_selector,omitempty"`
}

// RuleConfig configures a single firewall rule in the Standard IR.
type RuleConfig struct {
	Name   string     `json:"name,omitempty"`
	Order  uint64     `json:"order,omitempty"`
	Action Action     `json:"action"`
	Source *SourceRef `json:"source,omitempty"`

	Src EndpointMatch `json:"src,omitempty"`
	Dst EndpointMatch `json:"dst,omitempty"`

	Protos       []Proto    `json:"protos,omitempty"`
	NotProtos    []Proto    `json:"not_protos,omitempty"`
	IPFlags      []IPFlags  `json:"ip_flags,omitempty"`
	NotIPFlags   []IPFlags  `json:"not_ip_flags,omitempty"`
	IPFragment   *bool      `json:"ip_fragment,omitempty"`
	TCPFlags     []TCPFlags `json:"tcp_flags,omitempty"`
	NotTCPFlags  []TCPFlags `json:"not_tcp_flags,omitempty"`
	ICMPTypes    []uint8    `json:"icmp_types,omitempty"`
	NotICMPTypes []uint8    `json:"not_icmp_types,omitempty"`
	ICMPCodes    []uint8    `json:"icmp_codes,omitempty"`
	NotICMPCodes []uint8    `json:"not_icmp_codes,omitempty"`

	States        []FlowState     `json:"states,omitempty"`
	NotStates     []FlowState     `json:"not_states,omitempty"`
	Directions    []FlowDirection `json:"directions,omitempty"`
	NotDirections []FlowDirection `json:"not_directions,omitempty"`

	Meta        map[string]any `json:"meta,omitempty"`
	NotMeta     map[string]any `json:"not_meta,omitempty"`
	FlowMeta    map[string]any `json:"flow_meta,omitempty"`
	NotFlowMeta map[string]any `json:"not_flow_meta,omitempty"`

	Payload string `json:"payload,omitempty"`
}

// PolicyConfig configures a scoped, ordered collection of Rules within a Tier.
type PolicyConfig struct {
	Name      string       `json:"name"`
	Order     float64      `json:"order,omitempty"`
	Direction Direction    `json:"direction,omitempty"`
	Selector  string       `json:"selector,omitempty"`
	Rules     []RuleConfig `json:"rules,omitempty"`
	Source    *SourceRef   `json:"source,omitempty"`
}

// TierConfig configures an ordered evaluation Tier containing Policies.
type TierConfig struct {
	Name           string         `json:"name"`
	Order          float64        `json:"order,omitempty"`
	DefaultAction  Action         `json:"default_action,omitempty"`
	ApplyDefaultOn IsolationMode  `json:"apply_default_on,omitempty"`
	Policies       []PolicyConfig `json:"policies,omitempty"`
	Source         *SourceRef     `json:"source,omitempty"`
}

// EngineConfig is the top-level Standard IR v1 document.
type EngineConfig struct {
	Version       string       `json:"version,omitempty"`
	Name          string       `json:"name,omitempty"`
	DefaultAction Action       `json:"default_action,omitempty"`
	Sets          SetsConfig   `json:"sets,omitempty"`
	Tiers         []TierConfig `json:"tiers,omitempty"`
}

// ParseEngineConfigJSON decodes a Standard IR JSON document strictly (rejecting
// unknown fields and trailing data).
func ParseEngineConfigJSON(data []byte) (EngineConfig, error) {
	return LoadEngineConfigJSON(bytes.NewReader(data))
}

// LoadEngineConfigJSON decodes a Standard IR JSON document from r.
func LoadEngineConfigJSON(r io.Reader) (EngineConfig, error) {
	var cfg EngineConfig
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return EngineConfig{}, fmt.Errorf("decode firecore IR: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return EngineConfig{}, fmt.Errorf("decode firecore IR: unexpected trailing data")
	}
	return cfg, nil
}

// LoadEngineJSON decodes and compiles a Standard IR JSON document into an
// immutable Engine.
func LoadEngineJSON(r io.Reader) (*Engine, error) {
	cfg, err := LoadEngineConfigJSON(r)
	if err != nil {
		return nil, err
	}
	return NewEngine(cfg)
}

// ParsePacketSpecsJSON decodes a single PacketSpec JSON object, a JSON array of
// PacketSpec objects, or newline-delimited JSON objects (NDJSON).
func ParsePacketSpecsJSON(data []byte) ([]PacketSpec, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty packet JSON input")
	}
	if trimmed[0] == '[' {
		var specs []PacketSpec
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&specs); err != nil {
			return nil, fmt.Errorf("decode packet array: %w", err)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			return nil, fmt.Errorf("decode packet array: unexpected trailing data")
		}
		return specs, nil
	}

	var specs []PacketSpec
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	for {
		var spec PacketSpec
		if err := dec.Decode(&spec); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode packet[%d]: %w", len(specs), err)
		}
		specs = append(specs, spec)
	}
	return specs, nil
}
