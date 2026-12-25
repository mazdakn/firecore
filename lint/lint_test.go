package lint_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/lint"
)

func hasRule(rep *lint.Report, id string) bool {
	for _, d := range rep.Diagnostics {
		if d.RuleID == id {
			return true
		}
	}
	return false
}

func countRule(rep *lint.Report, id string) int {
	n := 0
	for _, d := range rep.Diagnostics {
		if d.RuleID == id {
			n++
		}
	}
	return n
}

func TestLintHygieneRulesFC001ToFC008(t *testing.T) {
	cfg := firecore.EngineConfig{
		Name:          "hygiene-test",
		DefaultAction: firecore.Drop,
		Sets: firecore.SetsConfig{
			IPSets: map[string]firecore.IPSetConfig{
				"unused-ips": {Include: []string{"10.0.0.0/24"}},
				"empty-ips":  {Include: []string{"10.0.0.0/24"}, Except: []string{"10.0.0.0/16"}},
			},
			PortSets: map[string]firecore.PortSetConfig{
				"empty-ports": {},
			},
		},
		Tiers: []firecore.TierConfig{
			{
				Name:           "dead-tier",
				Order:          10,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
			},
			{
				Name:           "main",
				Order:          10, // tied with dead-tier -> FC005
				ApplyDefaultOn: firecore.DefaultAlways,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{
					{
						Name:      "empty-pol",
						Order:     1,
						Direction: firecore.DirectionIngress,
						// In DefaultAlways tier, empty policy has no isolation effect -> FC003
					},
					{
						Name:      "dead-sel-pol",
						Order:     1, // tied with empty-pol -> FC005
						Direction: firecore.DirectionIngress,
						Selector:  "env == 'prod' && env == 'dev'", // FC008
						Rules: []firecore.RuleConfig{
							{Name: "r1", Action: firecore.Accept, Protos: []firecore.Proto{firecore.ProtoTCP}},
						},
					},
					{
						Name:      "checks",
						Order:     2,
						Direction: firecore.DirectionIngress,
						Selector:  "app == 'web'",
						Rules: []firecore.RuleConfig{
							{
								Name:   "icmp-with-ports",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoICMP},
								Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(80)}}, // FC006
							},
							{
								Name:      "contradictory-proto",
								Action:    firecore.Accept,
								Protos:    []firecore.Proto{firecore.ProtoTCP},
								NotProtos: []firecore.Proto{firecore.ProtoTCP}, // FC007
							},
							{
								Name:   "inline-empty-cidr",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoTCP},
								Src: firecore.EndpointMatch{
									Nets:       []string{"10.1.0.0/16"},
									ExceptNets: []string{"10.0.0.0/8"}, // FC002 + FC007
								},
							},
						},
					},
				},
			},
		},
	}

	rep, err := lint.New(lint.Options{}).AnalyzeConfig(cfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig: %v", err)
	}

	for _, id := range []string{"FC001", "FC002", "FC003", "FC004", "FC005", "FC006", "FC007", "FC008"} {
		if !hasRule(rep, id) {
			t.Errorf("expected lint rule %s, got diagnostics: %+v", id, rep.Diagnostics)
		}
	}
	if !rep.HasErrors() {
		t.Error("expected HasErrors() == true")
	}
}

func TestLintEmptyDefaultDenyPolicyNotFlagged(t *testing.T) {
	// Kubernetes default-deny policy: empty rules in selected_only + default_action=drop tier.
	cfg := firecore.EngineConfig{
		Name:          "k8s-default-deny",
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{{
			Name:           "netpol",
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop,
			Policies: []firecore.PolicyConfig{{
				Name:      "deny-all-ingress",
				Direction: firecore.DirectionIngress,
				Selector:  "k8s.io/namespace == 'prod'",
			}},
		}},
	}
	rep, err := lint.New(lint.Options{}).AnalyzeConfig(cfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig: %v", err)
	}
	if hasRule(rep, "FC003") {
		t.Errorf("valid default-deny policy should not trigger FC003: %+v", rep.Diagnostics)
	}
}

func TestLintSemanticShadowingConflictsAndUnreachableTiers(t *testing.T) {
	cfg := firecore.EngineConfig{
		Name:          "semantic-test",
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{
			{
				Name:           "tier1",
				Order:          10,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{
					{
						Name:      "p1",
						Order:     1,
						Direction: firecore.DirectionIngress,
						Selector:  "app == 'web'",
						Rules: []firecore.RuleConfig{
							{
								Name:   "allow-corp-https",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoTCP},
								Src:    firecore.EndpointMatch{Nets: []string{"10.0.0.0/8"}},
								Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{{Start: 443, End: 445}}},
							},
							{
								Name:   "shadowed-same-action",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoTCP},
								Src:    firecore.EndpointMatch{Nets: []string{"10.1.0.0/16"}},
								Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(443)}}, // FC101
							},
							{
								Name:   "conflict-drop-sub",
								Action: firecore.Drop,
								Protos: []firecore.Proto{firecore.ProtoTCP},
								Src:    firecore.EndpointMatch{Nets: []string{"10.2.0.0/16"}},
								Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(444)}}, // FC104
							},
							{
								Name:   "pass-udp",
								Action: firecore.Pass,
								Protos: []firecore.Proto{firecore.ProtoUDP},
							},
							{
								Name:   "after-pass-dns",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoUDP},
								Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(53)}}, // FC102
							},
						},
					},
					{
						Name:      "p2-trailing-drop",
						Order:     2,
						Direction: firecore.DirectionIngress,
						Selector:  "app == 'db'",
						Rules: []firecore.RuleConfig{
							{
								Name:   "redundant-drop",
								Action: firecore.Drop,
								Protos: []firecore.Proto{firecore.ProtoTCP}, // FC103
							},
						},
					},
				},
			},
			{
				Name:           "tier2-blocking",
				Order:          20,
				ApplyDefaultOn: firecore.DefaultAlways,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{{
					Name:  "allow-one",
					Rules: []firecore.RuleConfig{{Name: "r", Action: firecore.Accept, Protos: []firecore.Proto{firecore.ProtoTCP}, Src: firecore.EndpointMatch{Nets: []string{"10.0.0.1"}}}},
				}},
			},
			{
				Name:           "tier3-unreachable",
				Order:          30,
				ApplyDefaultOn: firecore.DefaultAlways,
				DefaultAction:  firecore.Drop, // FC105
			},
		},
	}

	rep, err := lint.New(lint.Options{}).AnalyzeConfig(cfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig: %v", err)
	}
	for _, id := range []string{"FC101", "FC102", "FC103", "FC104", "FC105"} {
		if !hasRule(rep, id) {
			t.Errorf("expected lint rule %s, got diagnostics: %+v", id, rep.Diagnostics)
		}
	}
}

func TestLintSecurityRulesFC201ToFC205(t *testing.T) {
	cfg := firecore.EngineConfig{
		Name:          "sec-test",
		DefaultAction: firecore.Accept, // FC204
		Tiers: []firecore.TierConfig{{
			Name:           "edge",
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop,
			Policies: []firecore.PolicyConfig{{
				Name:      "public-ingress",
				Direction: firecore.DirectionIngress,
				Selector:  "app == 'bastion'",
				Rules: []firecore.RuleConfig{
					{
						Name:   "allow-ssh-world",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoTCP},
						Src:    firecore.EndpointMatch{Nets: []string{"0.0.0.0/0"}},               // FC201 + FC203
						Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{{Start: 22, End: 22}}},
					},
					{
						Name:   "allow-wide-ports",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoTCP},
						Src:    firecore.EndpointMatch{Nets: []string{"10.0.0.0/8"}},
						Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{{Start: 1000, End: 5000}}}, // FC205
					},
					{
						Name:   "allow-everything",
						Action: firecore.Accept, // FC202
					},
				},
			}},
		}},
	}

	rep, err := lint.New(lint.Options{}).AnalyzeConfig(cfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig: %v", err)
	}
	for _, id := range []string{"FC201", "FC202", "FC203", "FC204", "FC205"} {
		if !hasRule(rep, id) {
			t.Errorf("expected lint rule %s, got diagnostics: %+v", id, rep.Diagnostics)
		}
	}

	// Private-only SSH should NOT trigger FC203.
	privCfg := firecore.EngineConfig{
		Name:          "private-ssh",
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{{
			Name:           "edge",
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop,
			Policies: []firecore.PolicyConfig{{
				Name:      "internal-ssh",
				Direction: firecore.DirectionIngress,
				Selector:  "app == 'bastion'",
				Rules: []firecore.RuleConfig{{
					Name:   "allow-corp-ssh",
					Action: firecore.Accept,
					Protos: []firecore.Proto{firecore.ProtoTCP},
					Src:    firecore.EndpointMatch{Nets: []string{"10.0.0.0/8"}},
					Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(22)}},
				}},
			}},
		}},
	}
	privRep, err := lint.New(lint.Options{}).AnalyzeConfig(privCfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig priv: %v", err)
	}
	if hasRule(privRep, "FC203") {
		t.Errorf("private RFC1918 SSH should not trigger FC203: %+v", privRep.Diagnostics)
	}
}

func TestLintInventoryAndSARIF(t *testing.T) {
	cfg := firecore.EngineConfig{
		Name:          "inv-test",
		DefaultAction: firecore.Accept,
		Tiers: []firecore.TierConfig{{
			Name:           "k8s",
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop,
			Policies: []firecore.PolicyConfig{
				{
					Name:      "allow-web-ingress",
					Direction: firecore.DirectionIngress,
					Selector:  "k8s.io/namespace == 'prod' && app == 'web'",
					Source:    &firecore.SourceRef{Model: "k8s-networkpolicy", Namespace: "prod", Name: "web", File: "policies.json", Line: 12},
					Rules: []firecore.RuleConfig{{
						Name:   "https",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoTCP},
						Src:    firecore.EndpointMatch{Nets: []string{"10.0.0.0/8"}},
						Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(443)}},
					}},
				},
				{
					Name:      "orphan-policy",
					Direction: firecore.DirectionIngress,
					Selector:  "k8s.io/namespace == 'prod' && app == 'ghost'", // FC301
				},
			},
		}},
	}

	inv := &lint.Inventory{
		Workloads: []lint.Workload{
			{Name: "web-0", Namespace: "prod", Labels: map[string]string{"app": "web"}},
			{Name: "db-0", Namespace: "prod", Labels: map[string]string{"app": "db"}}, // FC302 ingress + egress
		},
	}

	rep, err := lint.New(lint.Options{
		Inventory:    inv,
		DisableRules: []string{"FC204"},
	}).AnalyzeConfig(cfg)
	if err != nil {
		t.Fatalf("AnalyzeConfig: %v", err)
	}
	if !hasRule(rep, "FC301") {
		t.Errorf("expected FC301 for orphan-policy, got %+v", rep.Diagnostics)
	}
	// web-0 misses egress (1), db-0 misses ingress+egress (2) => 3 FC302 findings
	if got := countRule(rep, "FC302"); got != 3 {
		t.Errorf("expected 3 FC302 findings, got %d (%+v)", got, rep.Diagnostics)
	}
	if hasRule(rep, "FC204") {
		t.Error("FC204 should have been disabled")
	}

	// Verify SARIF v2.1.0 output structure
	sarifBytes, err := rep.MarshalSARIF()
	if err != nil {
		t.Fatalf("MarshalSARIF: %v", err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBytes, &sarif); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if sarif["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v; want 2.1.0", sarif["version"])
	}
	runs, ok := sarif["runs"].([]any)
	if !ok || len(runs) != 1 {
		t.Fatalf("SARIF runs = %v; want 1 run", sarif["runs"])
	}

	// Verify text formatter
	var buf bytes.Buffer
	if err := rep.WriteText(&buf); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if !strings.Contains(buf.String(), "FC301") || !strings.Contains(buf.String(), "summary:") {
		t.Errorf("unexpected text output:\n%s", buf.String())
	}
}
