package firecore_test

import (
	"encoding/json"
	"math"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/mazdakn/firecore"
)

func TestTieredCalicoStyleEvaluation(t *testing.T) {
	// Models a 3-tier Calico-like hierarchy:
	//   1) security (order 100): blocks bad-actors CIDR, logs + passes prod web
	//   2) platform (order 200): allows web ingress on 443 from frontend pods,
	//      selected_only default Drop
	//   3) profiles (order 1000): fallback allow-all for unselected endpoints
	eng, err := firecore.NewEngine(firecore.EngineConfig{
		Version:       firecore.IRVersionV1,
		Name:          "calico-style",
		DefaultAction: firecore.Drop,
		Sets: firecore.SetsConfig{
			IPSets: map[string]firecore.IPSetConfig{
				"blocked-ips": {Include: []string{"203.0.113.0/24"}},
			},
			PortSets: map[string]firecore.PortSetConfig{
				"web-ports": {Ports: []firecore.PortRange{firecore.SinglePort(80), firecore.SinglePort(443)}},
			},
		},
		Tiers: []firecore.TierConfig{
			{
				Name:           "profiles",
				Order:          1000,
				ApplyDefaultOn: firecore.DefaultAlways,
				DefaultAction:  firecore.Accept,
			},
			{
				Name:           "security",
				Order:          100,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{
					{
						Name:      "sec-block-and-pass",
						Order:     10,
						Direction: firecore.DirectionIngress,
						Selector:  "env == 'prod'",
						Source:    &firecore.SourceRef{Model: "calico", Name: "security.sec-block-and-pass"},
						Rules: []firecore.RuleConfig{
							{
								Name:   "log-prod",
								Action: firecore.Log,
								Protos: []firecore.Proto{firecore.ProtoTCP},
							},
							{
								Name:   "drop-blocked",
								Action: firecore.Drop,
								Src:    firecore.EndpointMatch{IPSets: []string{"blocked-ips"}},
							},
							{
								Name:   "pass-to-platform",
								Action: firecore.Pass,
							},
						},
					},
					{
						Name:      "sec-never-reached-after-pass",
						Order:     20,
						Direction: firecore.DirectionIngress,
						Selector:  "env == 'prod'",
						Rules: []firecore.RuleConfig{
							{Name: "drop-all", Action: firecore.Drop},
						},
					},
				},
			},
			{
				Name:           "platform",
				Order:          200,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{
					{
						Name:      "allow-web-ingress",
						Order:     50,
						Direction: firecore.DirectionIngress,
						Selector:  "app == 'web' && env == 'prod'",
						Rules: []firecore.RuleConfig{
							{
								Name:   "allow-from-frontend",
								Action: firecore.Accept,
								Protos: []firecore.Proto{firecore.ProtoTCP},
								Src:    firecore.EndpointMatch{Selector: "role == 'frontend'"},
								Dst:    firecore.EndpointMatch{PortSets: []string{"web-ports"}},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Valid prod web traffic: logged in security, passed to platform, accepted by allow-web-ingress.
	goodPkt := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.0.1.5:50000"),
		Dst:          netip.MustParseAddrPort("10.0.2.10:443"),
		Direction:    firecore.DirectionIngress,
		SrcLabels:    firecore.MapLabels{"role": "frontend"},
		TargetLabels: firecore.MapLabels{"app": "web", "env": "prod"},
		Size:         120,
	}
	res, err := eng.Evaluate(goodPkt, firecore.WithDetailedTrace())
	if err != nil {
		t.Fatalf("Evaluate(goodPkt): %v", err)
	}
	if res.FinalAction != firecore.Accept || res.MatchedTier != "platform" || res.MatchedRuleID != "allow-from-frontend" {
		t.Fatalf("unexpected goodPkt result: action=%v tier=%q rule=%q", res.FinalAction, res.MatchedTier, res.MatchedRuleID)
	}
	if len(res.Logs) != 1 || res.Logs[0].Rule != "log-prod" {
		t.Fatalf("expected 1 log event for log-prod, got %+v", res.Logs)
	}
	if eng.EvaluateFast(goodPkt) != firecore.Accept {
		t.Fatal("EvaluateFast(goodPkt) != accept")
	}

	// 2. Blocked IP in security tier: dropped before Pass.
	blockedPkt := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("203.0.113.9:50000"),
		Dst:          netip.MustParseAddrPort("10.0.2.10:443"),
		Direction:    firecore.DirectionIngress,
		SrcLabels:    firecore.MapLabels{"role": "frontend"},
		TargetLabels: firecore.MapLabels{"app": "web", "env": "prod"},
	}
	res, err = eng.Evaluate(blockedPkt, firecore.WithDryRun())
	if err != nil {
		t.Fatalf("Evaluate(blockedPkt): %v", err)
	}
	if res.FinalAction != firecore.Drop || res.MatchedTier != "security" || res.MatchedRuleID != "drop-blocked" {
		t.Fatalf("unexpected blockedPkt result: action=%v tier=%q rule=%q", res.FinalAction, res.MatchedTier, res.MatchedRuleID)
	}
	if res.Source == nil || res.Source.Name != "security.sec-block-and-pass" {
		t.Fatalf("expected inherited policy SourceRef, got %+v", res.Source)
	}
	if res.MatchedRule.PacketCount() != 0 {
		t.Fatalf("WithDryRun mutated rule PacketCount = %d; want 0", res.MatchedRule.PacketCount())
	}

	// 3. Prod web traffic from unauthorized role: passes security, selected by platform, dropped by platform default.
	unauthPkt := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.0.1.9:50000"),
		Dst:          netip.MustParseAddrPort("10.0.2.10:443"),
		Direction:    firecore.DirectionIngress,
		SrcLabels:    firecore.MapLabels{"role": "batch"},
		TargetLabels: firecore.MapLabels{"app": "web", "env": "prod"},
	}
	res, err = eng.Evaluate(unauthPkt, firecore.WithDetailedTrace())
	if err != nil {
		t.Fatalf("Evaluate(unauthPkt): %v", err)
	}
	if res.FinalAction != firecore.Drop || res.MatchedTier != "platform" || res.MatchedRuleID != "" {
		t.Fatalf("unexpected unauthPkt result: action=%v tier=%q rule=%q", res.FinalAction, res.MatchedTier, res.MatchedRuleID)
	}
	if eng.EvaluateFast(unauthPkt) != firecore.Drop {
		t.Fatal("EvaluateFast(unauthPkt) != drop")
	}

	// 4. Dev workload (not selected by security or platform): skips both tiers, accepted by profiles tier.
	devPkt := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.0.1.9:50000"),
		Dst:          netip.MustParseAddrPort("10.0.3.10:8080"),
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{"app": "web", "env": "dev"},
	}
	res, err = eng.Evaluate(devPkt)
	if err != nil {
		t.Fatalf("Evaluate(devPkt): %v", err)
	}
	if res.FinalAction != firecore.Accept || res.MatchedTier != "profiles" {
		t.Fatalf("unexpected devPkt result: action=%v tier=%q", res.FinalAction, res.MatchedTier)
	}
	if eng.EvaluateFast(devPkt) != firecore.Accept {
		t.Fatal("EvaluateFast(devPkt) != accept")
	}
}

func TestKubernetesStyleAdditiveIsolationAndMatchAll(t *testing.T) {
	eng, err := firecore.NewEngine(firecore.EngineConfig{
		Version:       firecore.IRVersionV1,
		DefaultAction: firecore.Accept, // Unselected pods are non-isolated (allowed)
		Tiers: []firecore.TierConfig{{
			Name:           "k8s-netpol",
			ApplyDefaultOn: firecore.DefaultSelectedOnly,
			DefaultAction:  firecore.Drop, // Selected pods are default-deny
			Policies: []firecore.PolicyConfig{
				{
					Name:      "allow-http",
					Direction: firecore.DirectionIngress,
					Selector:  "app == 'api'",
					Rules: []firecore.RuleConfig{{
						Name:   "http-from-cidr",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoTCP},
						Src: firecore.EndpointMatch{
							Nets:       []string{"10.0.0.0/8"},
							ExceptNets: []string{"10.99.0.0/16"},
						},
						Dst: firecore.EndpointMatch{
							Ports: []firecore.PortRange{{Start: 8080, End: 8090}},
						},
					}},
				},
				{
					Name:      "allow-all-from-admin",
					Direction: firecore.DirectionIngress,
					Selector:  "app == 'api'",
					Rules: []firecore.RuleConfig{{
						Name:   "admin-label",
						Action: firecore.Accept,
						Src:    firecore.EndpointMatch{Selector: "role == 'admin'"},
					}},
				},
			},
		}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Admin from 10.1.0.1 hitting port 8085 matches BOTH policies -> WithMatchAll reports both!
	pktBoth := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.1.0.1:40000"),
		Dst:          netip.MustParseAddrPort("10.2.0.1:8085"),
		Direction:    firecore.DirectionIngress,
		SrcLabels:    firecore.MapLabels{"role": "admin"},
		TargetLabels: firecore.MapLabels{"app": "api"},
	}
	res, err := eng.Evaluate(pktBoth, firecore.WithMatchAll(), firecore.WithDryRun())
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.FinalAction != firecore.Accept || res.MatchedPolicy != "allow-http" {
		t.Fatalf("expected first match allow-http, got action=%v policy=%q", res.FinalAction, res.MatchedPolicy)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("WithMatchAll Matches len = %d; want 2 (%+v)", len(res.Matches), res.Matches)
	}

	// Excluded CIDR 10.99.1.1 without admin label -> fails allow-http due to except_nets, fails admin -> implicit Drop.
	pktExcept := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.99.1.1:40000"),
		Dst:          netip.MustParseAddrPort("10.2.0.1:8085"),
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{"app": "api"},
	}
	res, err = eng.Evaluate(pktExcept, firecore.WithDetailedTrace())
	if err != nil {
		t.Fatalf("Evaluate(pktExcept): %v", err)
	}
	if res.FinalAction != firecore.Drop || res.MatchedTier != "k8s-netpol" {
		t.Fatalf("expected implicit tier drop for except_nets, got action=%v tier=%q", res.FinalAction, res.MatchedTier)
	}

	// Egress from app=api is NOT selected by any ingress policy -> non-isolated -> Engine default Accept.
	pktEgress := &firecore.Packet{
		Proto:        firecore.ProtoTCP,
		Src:          netip.MustParseAddrPort("10.2.0.1:40000"),
		Dst:          netip.MustParseAddrPort("1.1.1.1:443"),
		Direction:    firecore.DirectionEgress,
		TargetLabels: firecore.MapLabels{"app": "api"},
	}
	res, err = eng.Evaluate(pktEgress)
	if err != nil {
		t.Fatalf("Evaluate(pktEgress): %v", err)
	}
	if res.Verdict != firecore.Undecided || res.FinalAction != firecore.Accept {
		t.Fatalf("expected non-isolated egress accept, got verdict=%v final=%v", res.Verdict, res.FinalAction)
	}
}

func TestAllRuleCriteriaParity(t *testing.T) {
	isFrag := false
	rawSig := []byte("sig1")
	rule, err := firecore.NewRule(firecore.RuleConfig{
		Name:   "full-criteria",
		Action: firecore.Accept,
		Protos: []firecore.Proto{firecore.ProtoTCP},
		Src: firecore.EndpointMatch{
			Nets:        []string{"10.0.0.0/8"},
			NotNets:     []string{"10.9.0.0/16"},
			Ports:       []firecore.PortRange{{Start: 1024, End: 65535}},
			NotPorts:    []firecore.PortRange{firecore.SinglePort(2222)},
			Ifaces:      []string{"eth0"},
			NotIfaces:   []string{"eth1"},
			NotSelector: "untrusted == 'true'",
		},
		Dst: firecore.EndpointMatch{
			AddrPorts: []string{"192.168.1.10:443"},
		},
		IPFlags:       []firecore.IPFlags{firecore.IPFlagDF},
		NotIPFlags:    []firecore.IPFlags{firecore.IPFlagEvil},
		IPFragment:    &isFrag,
		TCPFlags:      []firecore.TCPFlags{firecore.TCPFlagSYN | firecore.TCPFlagACK},
		NotTCPFlags:   []firecore.TCPFlags{firecore.TCPFlagRST},
		States:        []firecore.FlowState{firecore.FlowStateEstablished},
		NotStates:     []firecore.FlowState{firecore.FlowStateClosed},
		Directions:    []firecore.FlowDirection{firecore.FlowDirForward},
		NotDirections: []firecore.FlowDirection{firecore.FlowDirReverse},
		Meta:          map[string]any{"score": int64(10), "sig": rawSig},
		NotMeta:       map[string]any{"blocked": true},
		FlowMeta:      map[string]any{"tier": "vip"},
		NotFlowMeta:   map[string]any{"quarantine": true},
		Payload:       `^GET /health`,
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	// Mutating caller slice must not affect compiled rule.
	rawSig[0] = 'X'

	pkt := &firecore.Packet{
		Proto:         firecore.ProtoTCP,
		Src:           netip.MustParseAddrPort("10.1.2.3:50000"),
		Dst:           netip.MustParseAddrPort("192.168.1.10:443"),
		IngressIface:  "eth0",
		HasIP:         true,
		IPFlags:       firecore.IPFlagDF,
		IPFragment:    false,
		HasTCP:        true,
		TCPFlags:      firecore.TCPFlagSYN | firecore.TCPFlagACK,
		HasFlow:       true,
		FlowState:     firecore.FlowStateEstablished,
		FlowDirection: firecore.FlowDirForward,
		Meta:          firecore.MapMeta{"score": 10, "sig": []byte("sig1")},
		FlowMeta:      firecore.MapMeta{"tier": "vip"},
		Payload:       []byte("GET /health HTTP/1.1"),
		Size:          64,
	}

	if !rule.Match(pkt) {
		t.Fatal("expected full-criteria rule to match")
	}
	if rule.PacketCount() != 1 || rule.ByteCount() != 64 {
		t.Fatalf("counters = (%d, %d); want (1, 64)", rule.PacketCount(), rule.ByteCount())
	}

	// Verify TCP NULL scan (flag 0) and ICMP type/code
	nullScan, err := firecore.NewRule(firecore.RuleConfig{
		Action:   firecore.Drop,
		TCPFlags: []firecore.TCPFlags{0},
	})
	if err != nil {
		t.Fatalf("NewRule nullScan: %v", err)
	}
	if !nullScan.Match(&firecore.Packet{HasTCP: true, TCPFlags: 0}) {
		t.Error("expected TCP NULL scan rule to match TCPFlags=0")
	}
	if nullScan.Match(&firecore.Packet{HasTCP: false, TCPFlags: 0}) {
		t.Error("TCP NULL scan should not match when HasTCP=false")
	}

	icmpRule, err := firecore.NewRule(firecore.RuleConfig{
		Action:    firecore.Accept,
		Protos:    []firecore.Proto{firecore.ProtoICMP},
		ICMPTypes: []uint8{8},
		ICMPCodes: []uint8{0},
	})
	if err != nil {
		t.Fatalf("NewRule icmp: %v", err)
	}
	if !icmpRule.Match(&firecore.Packet{Proto: firecore.ProtoICMP, HasICMP: true, ICMPType: 8, ICMPCode: 0}) {
		t.Error("expected ICMP echo request match")
	}
}

func TestJSONIRRoundTripAndValidation(t *testing.T) {
	irJSON := `{
		"version": "v1",
		"name": "edge-fw",
		"default_action": "drop",
		"sets": {
			"ip_sets": {
				"corp": { "include": ["10.0.0.0/8"], "except": ["10.99.0.0/16"] }
			}
		},
		"tiers": [
			{
				"name": "main",
				"order": 1,
				"apply_default_on": "always",
				"default_action": "drop",
				"policies": [
					{
						"name": "ingress-web",
						"direction": "ingress",
						"selector": "app == 'web'",
						"rules": [
							{
								"name": "allow-corp-https",
								"action": "accept",
								"protos": ["tcp"],
								"src": { "ip_sets": ["corp"] },
								"dst": { "ports": [443, "8443-8445"] },
								"tcp_flags": ["syn"]
							}
						]
					}
				]
			}
		]
	}`

	cfg, err := firecore.ParseEngineConfigJSON([]byte(irJSON))
	if err != nil {
		t.Fatalf("ParseEngineConfigJSON: %v", err)
	}
	reEncoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal EngineConfig: %v", err)
	}
	eng, err := firecore.LoadEngineJSON(strings.NewReader(string(reEncoded)))
	if err != nil {
		t.Fatalf("LoadEngineJSON round-trip: %v", err)
	}

	specs, err := firecore.ParsePacketSpecsJSON([]byte(`{
		"name": "corp-syn",
		"proto": "tcp",
		"src": "10.1.2.3:54321",
		"dst": "192.0.2.10:8444",
		"direction": "ingress",
		"tcp_flags": "syn",
		"dst_labels": { "app": "web" }
	}`))
	if err != nil {
		t.Fatalf("ParsePacketSpecsJSON: %v", err)
	}
	pkt, err := specs[0].ToPacket()
	if err != nil {
		t.Fatalf("ToPacket: %v", err)
	}
	res, err := eng.Evaluate(&pkt)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if res.FinalAction != firecore.Accept || res.MatchedRuleID != "allow-corp-https" {
		t.Fatalf("unexpected JSON IR result: action=%v rule=%q", res.FinalAction, res.MatchedRuleID)
	}

	// Unknown JSON field must fail strict decoding.
	if _, err := firecore.ParseEngineConfigJSON([]byte(`{"version":"v1","unknown_field":true}`)); err == nil {
		t.Error("expected error for unknown JSON field")
	}
}

func TestStoreConcurrentUpdatesAndReads(t *testing.T) {
	eng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Drop,
		Sets: firecore.SetsConfig{
			IPSets: map[string]firecore.IPSetConfig{
				"allowed": {Include: []string{"10.0.0.1"}},
			},
		},
		Tiers: []firecore.TierConfig{{
			Name: "main",
			Policies: []firecore.PolicyConfig{{
				Name: "p",
				Rules: []firecore.RuleConfig{{
					Name:   "allow-set",
					Action: firecore.Accept,
					Src:    firecore.EndpointMatch{IPSets: []string{"allowed"}},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	store, err := firecore.NewStore(eng)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var wg sync.WaitGroup
	// Concurrent readers
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := &firecore.Packet{Src: netip.MustParseAddrPort("10.0.0.2:1234")}
			for range 500 {
				_ = store.EvaluateFast(pkt)
			}
		}()
	}
	// Concurrent writer updating the IPSet
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 50 {
			if i%2 == 0 {
				_ = store.UpdateIPSet("allowed", firecore.IPSetConfig{Include: []string{"10.0.0.2"}})
			} else {
				_ = store.UpdateIPSet("allowed", firecore.IPSetConfig{Include: []string{"10.0.0.1"}})
			}
		}
	}()
	wg.Wait()

	if err := store.UpdateIPSet("allowed", firecore.IPSetConfig{Include: []string{"10.0.0.2"}}); err != nil {
		t.Fatalf("final UpdateIPSet: %v", err)
	}
	if got := store.EvaluateFast(&firecore.Packet{Src: netip.MustParseAddrPort("10.0.0.2:1234")}); got != firecore.Accept {
		t.Fatalf("after UpdateIPSet, EvaluateFast = %v; want accept", got)
	}
}

func TestEvaluateFastZeroAllocs(t *testing.T) {
	// 1. Flat single-policy fast path (darkoob profile)
	flatEng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Accept,
		Tiers: []firecore.TierConfig{{
			Name:           "flat",
			ApplyDefaultOn: firecore.DefaultAlways,
			Policies: []firecore.PolicyConfig{{
				Name: "rules",
				Rules: []firecore.RuleConfig{
					{
						Name:   "drop-https",
						Action: firecore.Drop,
						Protos: []firecore.Proto{firecore.ProtoTCP},
						Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(443)}},
					},
					{
						Name:   "allow-dns",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoUDP},
						Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{firecore.SinglePort(53)}},
					},
				},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("NewEngine flat: %v", err)
	}

	pkt := &firecore.Packet{
		Proto: firecore.ProtoUDP,
		Src:   netip.MustParseAddrPort("10.0.0.1:12345"),
		Dst:   netip.MustParseAddrPort("10.0.0.2:53"),
		Size:  42,
	}
	allocs := testing.AllocsPerRun(200, func() {
		if got := flatEng.EvaluateFast(pkt); got != firecore.Accept {
			t.Fatalf("flat EvaluateFast = %v; want accept", got)
		}
	})
	if allocs != 0 {
		t.Fatalf("flat EvaluateFast allocated %.1f times/op; want 0", allocs)
	}

	// 2. Multi-tier + selector + Store fast path
	tieredEng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{
			{
				Name: "t1",
				Policies: []firecore.PolicyConfig{{
					Name:      "p1",
					Direction: firecore.DirectionIngress,
					Selector:  "app == 'web'",
					Rules:     []firecore.RuleConfig{{Name: "pass", Action: firecore.Pass}},
				}},
			},
			{
				Name: "t2",
				Policies: []firecore.PolicyConfig{{
					Name:      "p2",
					Direction: firecore.DirectionIngress,
					Selector:  "app == 'web'",
					Rules: []firecore.RuleConfig{{
						Name:   "allow-dns",
						Action: firecore.Accept,
						Protos: []firecore.Proto{firecore.ProtoUDP},
					}},
				}},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine tiered: %v", err)
	}
	store, _ := firecore.NewStore(tieredEng)
	tieredPkt := &firecore.Packet{
		Proto:        firecore.ProtoUDP,
		Direction:    firecore.DirectionIngress,
		TargetLabels: firecore.MapLabels{"app": "web"},
	}
	allocs = testing.AllocsPerRun(200, func() {
		if got := store.EvaluateFast(tieredPkt); got != firecore.Accept {
			t.Fatalf("tiered Store.EvaluateFast = %v; want accept", got)
		}
	})
	if allocs != 0 {
		t.Fatalf("tiered Store.EvaluateFast allocated %.1f times/op; want 0", allocs)
	}

	// 3. FlowMeta + Meta zero-alloc path
	metaRule, err := firecore.NewRule(firecore.RuleConfig{
		Protos:      []firecore.Proto{firecore.ProtoUDP},
		Meta:        map[string]any{"env": "prod"},
		FlowMeta:    map[string]any{"tier": "vip"},
		NotFlowMeta: map[string]any{"blocked": true},
	})
	if err != nil {
		t.Fatalf("NewRule metaRule: %v", err)
	}
	metaPkt := &firecore.Packet{
		Proto:    firecore.ProtoUDP,
		Meta:     firecore.MapMeta{"env": "prod"},
		FlowMeta: firecore.MapMeta{"tier": "vip"},
	}
	allocs = testing.AllocsPerRun(200, func() {
		if !metaRule.Match(metaPkt) {
			t.Fatal("metaRule.Match = false; want true")
		}
	})
	if allocs != 0 {
		t.Fatalf("metaRule.Match allocated %.1f times/op; want 0", allocs)
	}
}

func BenchmarkEvaluateFastFlat(b *testing.B) {
	eng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{{
			Name: "flat",
			Policies: []firecore.PolicyConfig{{
				Name: "rules",
				Rules: []firecore.RuleConfig{{
					Name:   "allow-web",
					Action: firecore.Accept,
					Protos: []firecore.Proto{firecore.ProtoTCP},
					Src: firecore.EndpointMatch{
						Nets:     []string{"10.0.0.0/8"},
						NotPorts: []firecore.PortRange{firecore.SinglePort(22)},
					},
					Dst: firecore.EndpointMatch{
						Ports: []firecore.PortRange{firecore.SinglePort(80), firecore.SinglePort(443)},
					},
				}},
			}},
		}},
	})
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}
	pkt := &firecore.Packet{
		Proto: firecore.ProtoTCP,
		Src:   netip.MustParseAddrPort("10.1.2.3:54321"),
		Dst:   netip.MustParseAddrPort("1.1.1.1:443"),
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = eng.EvaluateFast(pkt)
	}
}

func BenchmarkRuleMatchFlowMeta(b *testing.B) {
	r, err := firecore.NewRule(firecore.RuleConfig{
		Protos:      []firecore.Proto{firecore.ProtoUDP},
		FlowMeta:    map[string]any{"tier": "vip"},
		NotFlowMeta: map[string]any{"blocked": true},
	})
	if err != nil {
		b.Fatalf("NewRule: %v", err)
	}
	pkt := &firecore.Packet{
		Proto:    firecore.ProtoUDP,
		Src:      netip.MustParseAddrPort("10.0.0.1:1000"),
		Dst:      netip.MustParseAddrPort("10.0.0.2:53"),
		FlowMeta: firecore.MapMeta{"tier": "vip"},
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = r.Match(pkt)
	}
}

func TestMatchAllPassPreservesEffectiveVerdict(t *testing.T) {
	// Regression test: WithMatchAll must keep Verdict/FinalAction identical to
	// standard evaluation even when a Pass rule in tier 1 is followed by an
	// unreachable Drop rule in tier 1 and an Accept rule in tier 2.
	eng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Drop,
		Tiers: []firecore.TierConfig{
			{
				Name:           "tier1",
				Order:          10,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{{
					Name: "p1",
					Rules: []firecore.RuleConfig{
						{Name: "pass-all", Action: firecore.Pass},
						{Name: "unreachable-log", Action: firecore.Log},
						{Name: "unreachable-drop", Action: firecore.Drop},
					},
				}},
			},
			{
				Name:           "tier2",
				Order:          20,
				ApplyDefaultOn: firecore.DefaultSelectedOnly,
				DefaultAction:  firecore.Drop,
				Policies: []firecore.PolicyConfig{{
					Name: "p2",
					Rules: []firecore.RuleConfig{
						{Name: "allow-tier2", Action: firecore.Accept},
					},
				}},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	pkt := &firecore.Packet{Proto: firecore.ProtoTCP}
	normal, err := eng.Evaluate(pkt, firecore.WithDryRun())
	if err != nil {
		t.Fatalf("Evaluate normal: %v", err)
	}
	all, err := eng.Evaluate(pkt, firecore.WithDryRun(), firecore.WithMatchAll())
	if err != nil {
		t.Fatalf("Evaluate matchAll: %v", err)
	}
	if normal.FinalAction != firecore.Accept || normal.MatchedTier != "tier2" {
		t.Fatalf("normal = (%v, %q); want (accept, tier2)", normal.FinalAction, normal.MatchedTier)
	}
	if all.FinalAction != normal.FinalAction || all.Verdict != normal.Verdict || all.MatchedTier != normal.MatchedTier || all.MatchedRuleID != normal.MatchedRuleID {
		t.Fatalf("WithMatchAll diverged from normal verdict: got (%v, %v, %q, %q); want (%v, %v, %q, %q)",
			all.FinalAction, all.Verdict, all.MatchedTier, all.MatchedRuleID,
			normal.FinalAction, normal.Verdict, normal.MatchedTier, normal.MatchedRuleID)
	}
	if len(all.Logs) != 0 {
		t.Fatalf("unreachable log after Pass should not appear in effective Logs: %+v", all.Logs)
	}
	if len(all.Matches) != 4 {
		t.Fatalf("WithMatchAll Matches len = %d; want 4 (%+v)", len(all.Matches), all.Matches)
	}
}

func TestBareIPDoesNotMatchPortZeroAndNaNOrderRejected(t *testing.T) {
	// Bare IP (port 0) must not match positive port criteria including 0-1024.
	r, err := firecore.NewRule(firecore.RuleConfig{
		Action: firecore.Accept,
		Dst:    firecore.EndpointMatch{Ports: []firecore.PortRange{{Start: 0, End: 1024}}},
	})
	if err != nil {
		t.Fatalf("NewRule: %v", err)
	}
	spec := firecore.PacketSpec{Proto: firecore.ProtoICMP, Dst: "10.0.0.1"}
	pkt, err := spec.ToPacket()
	if err != nil {
		t.Fatalf("ToPacket: %v", err)
	}
	if r.Match(&pkt) {
		t.Fatal("bare IP packet should not match positive port range 0-1024")
	}

	// NaN / Inf orders must fail compile.
	if _, err := firecore.NewEngine(firecore.EngineConfig{
		Tiers: []firecore.TierConfig{{Name: "bad", Order: math.NaN()}},
	}); err == nil {
		t.Fatal("expected error for NaN tier order")
	}
	if _, err := firecore.NewEngine(firecore.EngineConfig{
		Tiers: []firecore.TierConfig{{
			Name:     "ok",
			Policies: []firecore.PolicyConfig{{Name: "bad", Order: math.Inf(1)}},
		}},
	}); err == nil {
		t.Fatal("expected error for +Inf policy order")
	}
}
