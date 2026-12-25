// Package k8s translates Kubernetes networking.k8s.io/v1 NetworkPolicy JSON
// documents (single objects, NetworkPolicyList, arrays, or NDJSON) into
// firecore Standard IR v1 EngineConfig using only the Go standard library.
package k8s

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/selector"
)

// NamespaceLabelKey is the canonical label key used to encode a workload's
// Kubernetes namespace in firecore selectors.
const NamespaceLabelKey = "k8s.io/namespace"

// NamespaceLabelPrefix prefixes non-name labels referenced by Kubernetes
// namespaceSelector expressions so they do not collide with pod labels.
const NamespaceLabelPrefix = "ns/"

const (
	protoSCTP firecore.Proto = 132
)

// NetworkPolicy models a networking.k8s.io/v1 NetworkPolicy JSON object.
type NetworkPolicy struct {
	APIVersion string            `json:"apiVersion,omitempty"`
	Kind       string            `json:"kind,omitempty"`
	Metadata   ObjectMeta        `json:"metadata"`
	Spec       NetworkPolicySpec `json:"spec"`
}

// NetworkPolicyList models a Kubernetes List or NetworkPolicyList envelope.
type NetworkPolicyList struct {
	APIVersion string          `json:"apiVersion,omitempty"`
	Kind       string          `json:"kind,omitempty"`
	Items      []NetworkPolicy `json:"items"`
}

// ObjectMeta holds Kubernetes object metadata relevant to policy translation.
type ObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// NetworkPolicySpec models networking.k8s.io/v1 NetworkPolicySpec.
type NetworkPolicySpec struct {
	PodSelector LabelSelector              `json:"podSelector"`
	Ingress     []NetworkPolicyIngressRule `json:"ingress,omitempty"`
	Egress      []NetworkPolicyEgressRule  `json:"egress,omitempty"`
	PolicyTypes []string                   `json:"policyTypes,omitempty"`
}

// LabelSelector models meta/v1 LabelSelector.
type LabelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels,omitempty"`
	MatchExpressions []LabelSelectorRequirement `json:"matchExpressions,omitempty"`
}

// LabelSelectorRequirement models meta/v1 LabelSelectorRequirement.
type LabelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

// NetworkPolicyIngressRule models networking.k8s.io/v1 NetworkPolicyIngressRule.
type NetworkPolicyIngressRule struct {
	Ports []NetworkPolicyPort `json:"ports,omitempty"`
	From  []NetworkPolicyPeer `json:"from,omitempty"`
}

// NetworkPolicyEgressRule models networking.k8s.io/v1 NetworkPolicyEgressRule.
type NetworkPolicyEgressRule struct {
	Ports []NetworkPolicyPort `json:"ports,omitempty"`
	To    []NetworkPolicyPeer `json:"to,omitempty"`
}

// NetworkPolicyPort models networking.k8s.io/v1 NetworkPolicyPort.
type NetworkPolicyPort struct {
	Protocol string          `json:"protocol,omitempty"`
	Port     json.RawMessage `json:"port,omitempty"`
	EndPort  *uint16         `json:"endPort,omitempty"`
}

// NetworkPolicyPeer models networking.k8s.io/v1 NetworkPolicyPeer.
type NetworkPolicyPeer struct {
	PodSelector       *LabelSelector `json:"podSelector,omitempty"`
	NamespaceSelector *LabelSelector `json:"namespaceSelector,omitempty"`
	IPBlock           *IPBlock       `json:"ipBlock,omitempty"`
}

// IPBlock models networking.k8s.io/v1 IPBlock.
type IPBlock struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except,omitempty"`
}

// TranslateOptions customizes Kubernetes NetworkPolicy translation.
type TranslateOptions struct {
	// EngineName sets EngineConfig.Name (defaults to "k8s-networkpolicy").
	EngineName string
	// SourceFile populates SourceRef.File on emitted tiers/policies/rules.
	SourceFile string
	// NamedPorts optionally resolves Kubernetes named ports (e.g. "metrics" -> 9090).
	NamedPorts map[string]uint16
}

// IsKubernetesJSON reports whether raw JSON appears to be a Kubernetes
// NetworkPolicy, NetworkPolicyList, or List of NetworkPolicies.
func IsKubernetesJSON(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '[' {
		var items []struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
		}
		if err := json.Unmarshal(trimmed, &items); err == nil && len(items) > 0 {
			return isK8sHeader(items[0].APIVersion, items[0].Kind)
		}
		return false
	}
	var hdr struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := json.NewDecoder(bytes.NewReader(trimmed)).Decode(&hdr); err != nil {
		return false
	}
	return isK8sHeader(hdr.APIVersion, hdr.Kind)
}

func isK8sHeader(apiVersion, kind string) bool {
	if kind == "NetworkPolicy" || kind == "NetworkPolicyList" {
		return true
	}
	if kind == "List" && strings.Contains(apiVersion, "v1") {
		return true
	}
	return strings.HasPrefix(apiVersion, "networking.k8s.io/")
}

// ParseNetworkPoliciesJSON decodes one or more NetworkPolicy objects from a
// single NetworkPolicy JSON object, a NetworkPolicyList/List, a JSON array, or
// newline-delimited JSON objects.
func ParseNetworkPoliciesJSON(data []byte) ([]NetworkPolicy, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty Kubernetes NetworkPolicy JSON input")
	}

	if trimmed[0] == '[' {
		var out []NetworkPolicy
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return nil, fmt.Errorf("decode NetworkPolicy array: %w", err)
		}
		return out, nil
	}

	var policies []NetworkPolicy
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode Kubernetes JSON: %w", err)
		}
		var env struct {
			Kind  string            `json:"kind"`
			Items []json.RawMessage `json:"items"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("decode Kubernetes envelope: %w", err)
		}
		switch env.Kind {
		case "NetworkPolicyList", "List":
			for i, item := range env.Items {
				var np NetworkPolicy
				if err := json.Unmarshal(item, &np); err != nil {
					return nil, fmt.Errorf("decode List item[%d]: %w", i, err)
				}
				if np.Kind != "" && np.Kind != "NetworkPolicy" {
					continue
				}
				policies = append(policies, np)
			}
		case "", "NetworkPolicy":
			var np NetworkPolicy
			if err := json.Unmarshal(raw, &np); err != nil {
				return nil, fmt.Errorf("decode NetworkPolicy: %w", err)
			}
			policies = append(policies, np)
		default:
			return nil, fmt.Errorf("unsupported Kubernetes kind %q (expected NetworkPolicy or NetworkPolicyList)", env.Kind)
		}
	}
	return policies, nil
}

// Translate converts Kubernetes NetworkPolicy objects into a firecore Standard
// IR v1 EngineConfig honoring Kubernetes additive isolation semantics.
func Translate(policies []NetworkPolicy, opts TranslateOptions) (firecore.EngineConfig, error) {
	engineName := opts.EngineName
	if engineName == "" {
		engineName = "k8s-networkpolicy"
	}

	var outPolicies []firecore.PolicyConfig
	for i, np := range policies {
		ns := np.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		name := np.Metadata.Name
		if name == "" {
			name = fmt.Sprintf("netpol-%d", i)
		}

		targetSel, err := buildScopedPodSelector(ns, &np.Spec.PodSelector)
		if err != nil {
			return firecore.EngineConfig{}, fmt.Errorf("networkpolicy %s/%s: podSelector: %w", ns, name, err)
		}

		hasIngress, hasEgress, err := effectivePolicyTypes(np.Spec)
		if err != nil {
			return firecore.EngineConfig{}, fmt.Errorf("networkpolicy %s/%s: %w", ns, name, err)
		}

		if hasIngress {
			polCfg := firecore.PolicyConfig{
				Name:      fmt.Sprintf("%s/%s:ingress", ns, name),
				Direction: firecore.DirectionIngress,
				Selector:  targetSel.String(),
				Source: &firecore.SourceRef{
					Model:     "k8s-networkpolicy",
					Namespace: ns,
					Name:      name,
					Section:   "ingress",
					File:      opts.SourceFile,
					Path:      "spec.ingress",
				},
			}
			for ri, ir := range np.Spec.Ingress {
				rules, err := translateRule(ns, name, "ingress", ri, ir.From, ir.Ports, opts)
				if err != nil {
					return firecore.EngineConfig{}, fmt.Errorf("networkpolicy %s/%s ingress[%d]: %w", ns, name, ri, err)
				}
				polCfg.Rules = append(polCfg.Rules, rules...)
			}
			outPolicies = append(outPolicies, polCfg)
		}

		if hasEgress {
			polCfg := firecore.PolicyConfig{
				Name:      fmt.Sprintf("%s/%s:egress", ns, name),
				Direction: firecore.DirectionEgress,
				Selector:  targetSel.String(),
				Source: &firecore.SourceRef{
					Model:     "k8s-networkpolicy",
					Namespace: ns,
					Name:      name,
					Section:   "egress",
					File:      opts.SourceFile,
					Path:      "spec.egress",
				},
			}
			for ri, er := range np.Spec.Egress {
				rules, err := translateRule(ns, name, "egress", ri, er.To, er.Ports, opts)
				if err != nil {
					return firecore.EngineConfig{}, fmt.Errorf("networkpolicy %s/%s egress[%d]: %w", ns, name, ri, err)
				}
				polCfg.Rules = append(polCfg.Rules, rules...)
			}
			outPolicies = append(outPolicies, polCfg)
		}
	}

	return firecore.EngineConfig{
		Version:       firecore.IRVersionV1,
		Name:          engineName,
		DefaultAction: firecore.Accept, // Unselected pods are non-isolated in Kubernetes
		Tiers: []firecore.TierConfig{{
			Name:           "k8s-networkpolicy",
			Order:          100,
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop, // Selected pods are default-deny
			Policies:       outPolicies,
		}},
	}, nil
}

func effectivePolicyTypes(spec NetworkPolicySpec) (ingress, egress bool, err error) {
	if len(spec.PolicyTypes) == 0 {
		return true, len(spec.Egress) > 0, nil
	}
	for _, pt := range spec.PolicyTypes {
		switch pt {
		case "Ingress":
			ingress = true
		case "Egress":
			egress = true
		default:
			return false, false, fmt.Errorf("unknown policyType %q (supported: Ingress, Egress)", pt)
		}
	}
	return ingress, egress, nil
}

type protoPorts struct {
	proto firecore.Proto
	ports []firecore.PortRange
	any   bool // true if a port entry omitted the port number (all ports for this proto)
}

func translateRule(
	ns, name, section string,
	ruleIdx int,
	peers []NetworkPolicyPeer,
	ports []NetworkPolicyPort,
	opts TranslateOptions,
) ([]firecore.RuleConfig, error) {
	// Resolve ports grouped by protocol.
	portGroups, err := groupPortsByProto(ports, opts.NamedPorts)
	if err != nil {
		return nil, err
	}

	// Empty peers list means allow from/to all peers.
	peerMatches := make([]firecore.EndpointMatch, 0, max(1, len(peers)))
	if len(peers) == 0 {
		peerMatches = append(peerMatches, firecore.EndpointMatch{})
	} else {
		for pi, peer := range peers {
			ep, err := translatePeer(ns, peer)
			if err != nil {
				return nil, fmt.Errorf("peer[%d]: %w", pi, err)
			}
			peerMatches = append(peerMatches, ep)
		}
	}

	var out []firecore.RuleConfig
	ruleNum := 0
	for pi, peerEP := range peerMatches {
		if len(portGroups) == 0 {
			r := firecore.RuleConfig{
				Name:   fmt.Sprintf("%s-%d-peer-%d", section, ruleIdx, pi),
				Action: firecore.Accept,
				Source: &firecore.SourceRef{
					Model:     "k8s-networkpolicy",
					Namespace: ns,
					Name:      name,
					Section:   section,
					Index:     ruleIdx,
					File:      opts.SourceFile,
					Path:      fmt.Sprintf("spec.%s[%d]", section, ruleIdx),
				},
			}
			if section == "ingress" {
				r.Src = peerEP
			} else {
				r.Dst = peerEP
			}
			out = append(out, r)
			ruleNum++
			continue
		}

		for _, pg := range portGroups {
			r := firecore.RuleConfig{
				Name:   fmt.Sprintf("%s-%d-peer-%d-%s", section, ruleIdx, pi, protoSlug(pg.proto)),
				Action: firecore.Accept,
				Protos: []firecore.Proto{pg.proto},
				Source: &firecore.SourceRef{
					Model:     "k8s-networkpolicy",
					Namespace: ns,
					Name:      name,
					Section:   section,
					Index:     ruleIdx,
					File:      opts.SourceFile,
					Path:      fmt.Sprintf("spec.%s[%d]", section, ruleIdx),
				},
			}
			if section == "ingress" {
				r.Src = peerEP
				if !pg.any && len(pg.ports) > 0 {
					r.Dst.Ports = slices.Clone(pg.ports)
				}
			} else {
				dstEP := peerEP
				if !pg.any && len(pg.ports) > 0 {
					dstEP.Ports = slices.Clone(pg.ports)
				}
				r.Dst = dstEP
			}
			out = append(out, r)
			ruleNum++
		}
	}
	_ = ruleNum
	return out, nil
}

func protoSlug(p firecore.Proto) string {
	if p == protoSCTP {
		return "sctp"
	}
	return p.String()
}

func groupPortsByProto(ports []NetworkPolicyPort, namedPorts map[string]uint16) ([]protoPorts, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	byProto := make(map[firecore.Proto]*protoPorts)
	var order []firecore.Proto

	for i, np := range ports {
		proto, err := parseK8sProto(np.Protocol)
		if err != nil {
			return nil, fmt.Errorf("ports[%d]: %w", i, err)
		}
		pg, exists := byProto[proto]
		if !exists {
			pg = &protoPorts{proto: proto}
			byProto[proto] = pg
			order = append(order, proto)
		}
		if len(bytes.TrimSpace(np.Port)) == 0 || string(bytes.TrimSpace(np.Port)) == "null" {
			if np.EndPort != nil {
				return nil, fmt.Errorf("ports[%d]: endPort requires port to be specified", i)
			}
			pg.any = true
			continue
		}
		pr, err := parseK8sPort(np.Port, np.EndPort, namedPorts)
		if err != nil {
			return nil, fmt.Errorf("ports[%d]: %w", i, err)
		}
		pg.ports = append(pg.ports, pr)
	}

	out := make([]protoPorts, 0, len(order))
	for _, p := range order {
		out = append(out, *byProto[p])
	}
	return out, nil
}

func parseK8sProto(raw string) (firecore.Proto, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "TCP":
		return firecore.ProtoTCP, nil
	case "UDP":
		return firecore.ProtoUDP, nil
	case "SCTP":
		return protoSCTP, nil
	default:
		return 0, fmt.Errorf("unsupported Kubernetes protocol %q (supported: TCP, UDP, SCTP)", raw)
	}
}

func parseK8sPort(raw json.RawMessage, endPort *uint16, namedPorts map[string]uint16) (firecore.PortRange, error) {
	var num uint16
	if err := json.Unmarshal(raw, &num); err == nil {
		if num == 0 {
			return firecore.PortRange{}, fmt.Errorf("port number must be >= 1")
		}
		end := num
		if endPort != nil {
			if *endPort < num {
				return firecore.PortRange{}, fmt.Errorf("endPort %d must be >= port %d", *endPort, num)
			}
			end = *endPort
		}
		return firecore.PortRange{Start: num, End: end}, nil
	}

	var name string
	if err := json.Unmarshal(raw, &name); err == nil {
		if endPort != nil {
			return firecore.PortRange{}, fmt.Errorf("endPort cannot be used with named port %q", name)
		}
		if n, ok := namedPorts[name]; ok {
			return firecore.SinglePort(n), nil
		}
		if pr, err := firecore.ParsePortRange(name); err == nil && pr.IsSingle() {
			return pr, nil
		}
		return firecore.PortRange{}, fmt.Errorf("unresolved named port %q (provide port mapping via inventory or NamedPorts)", name)
	}

	return firecore.PortRange{}, fmt.Errorf("invalid port %s", string(raw))
}

func translatePeer(policyNS string, peer NetworkPolicyPeer) (firecore.EndpointMatch, error) {
	hasSel := peer.PodSelector != nil || peer.NamespaceSelector != nil
	if peer.IPBlock != nil && hasSel {
		return firecore.EndpointMatch{}, fmt.Errorf("ipBlock cannot be combined with podSelector or namespaceSelector")
	}
	if peer.IPBlock != nil {
		if strings.TrimSpace(peer.IPBlock.CIDR) == "" {
			return firecore.EndpointMatch{}, fmt.Errorf("ipBlock.cidr must not be empty")
		}
		return firecore.EndpointMatch{
			Nets:       []string{peer.IPBlock.CIDR},
			ExceptNets: slices.Clone(peer.IPBlock.Except),
		}, nil
	}

	var parts []*selector.Selector
	if peer.NamespaceSelector != nil {
		nsSel, err := translateLabelSelector(peer.NamespaceSelector, mapNamespaceLabelKey)
		if err != nil {
			return firecore.EndpointMatch{}, fmt.Errorf("namespaceSelector: %w", err)
		}
		parts = append(parts, nsSel)
	} else if peer.PodSelector != nil {
		// podSelector without namespaceSelector is scoped to the policy's own namespace.
		nsEq, err := selector.Eq(NamespaceLabelKey, policyNS)
		if err != nil {
			return firecore.EndpointMatch{}, err
		}
		parts = append(parts, nsEq)
	}
	if peer.PodSelector != nil {
		podSel, err := translateLabelSelector(peer.PodSelector, identityKey)
		if err != nil {
			return firecore.EndpointMatch{}, fmt.Errorf("podSelector: %w", err)
		}
		parts = append(parts, podSel)
	}
	if len(parts) == 0 {
		return firecore.EndpointMatch{}, nil
	}
	return firecore.EndpointMatch{
		Selector: selector.And(parts...).String(),
	}, nil
}

func buildScopedPodSelector(ns string, ls *LabelSelector) (*selector.Selector, error) {
	nsEq, err := selector.Eq(NamespaceLabelKey, ns)
	if err != nil {
		return nil, err
	}
	podSel, err := translateLabelSelector(ls, identityKey)
	if err != nil {
		return nil, err
	}
	if podSel == nil || podSel.IsTautology() {
		return nsEq, nil
	}
	return selector.And(nsEq, podSel), nil
}

func identityKey(k string) string { return k }

func mapNamespaceLabelKey(k string) string {
	if k == "kubernetes.io/metadata.name" {
		return NamespaceLabelKey
	}
	return NamespaceLabelPrefix + k
}

func translateLabelSelector(ls *LabelSelector, mapKey func(string) string) (*selector.Selector, error) {
	if ls == nil || (len(ls.MatchLabels) == 0 && len(ls.MatchExpressions) == 0) {
		return selector.All(), nil
	}
	var parts []*selector.Selector
	for _, k := range slices.Sorted(maps.Keys(ls.MatchLabels)) {
		s, err := selector.Eq(mapKey(k), ls.MatchLabels[k])
		if err != nil {
			return nil, err
		}
		parts = append(parts, s)
	}
	for i, req := range ls.MatchExpressions {
		mapped := mapKey(req.Key)
		switch req.Operator {
		case "In":
			if len(req.Values) == 0 {
				return nil, fmt.Errorf("matchExpressions[%d]: operator In requires non-empty values", i)
			}
			s, err := selector.In(mapped, req.Values...)
			if err != nil {
				return nil, err
			}
			parts = append(parts, s)
		case "NotIn":
			if len(req.Values) == 0 {
				return nil, fmt.Errorf("matchExpressions[%d]: operator NotIn requires non-empty values", i)
			}
			s, err := selector.NotIn(mapped, req.Values...)
			if err != nil {
				return nil, err
			}
			parts = append(parts, s)
		case "Exists":
			s, err := selector.Has(mapped)
			if err != nil {
				return nil, err
			}
			parts = append(parts, s)
		case "DoesNotExist":
			s, err := selector.Has(mapped)
			if err != nil {
				return nil, err
			}
			parts = append(parts, selector.Not(s))
		default:
			return nil, fmt.Errorf("matchExpressions[%d]: unsupported operator %q", i, req.Operator)
		}
	}
	return selector.And(parts...), nil
}
