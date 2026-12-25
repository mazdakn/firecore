package firecore_test

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/mazdakn/firecore"
)

func TestIPSetIncludeAndExcept(t *testing.T) {
	s, err := firecore.NewIPSet(firecore.IPSetConfig{
		Include: []string{"10.0.0.0/8", "2001:db8::/32", "192.168.1.5"},
		Except:  []string{"10.1.0.0/16", "10.2.3.4"},
	})
	if err != nil {
		t.Fatalf("NewIPSet: %v", err)
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.2.3.5", true},
		{"10.1.5.6", false},           // excluded by CIDR
		{"10.2.3.4", false},           // excluded by exact IP
		{"::ffff:10.0.0.1", true},     // 4-in-6 unmapped
		{"::ffff:10.1.0.5", false},    // 4-in-6 excluded
		{"192.168.1.5", true},         // exact include
		{"192.168.1.6", false},        // outside include
		{"2001:db8::1", true},         // IPv6 include
		{"2001:db8::1%eth0", true},    // zone stripped
		{"2001:db9::1", false},        // outside IPv6
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.ip)
		if got := s.Match(addr); got != tc.want {
			t.Errorf("IPSet.Match(%s) = %v; want %v", tc.ip, got, tc.want)
		}
	}

	if s.Match(netip.Addr{}) {
		t.Error("IPSet should not match invalid Addr")
	}
	if _, err := firecore.NewIPSet(firecore.IPSetConfig{Include: []string{"not-an-ip"}}); err == nil {
		t.Error("expected error for invalid IP")
	}
	if _, err := firecore.NewIPSet(firecore.IPSetConfig{Include: []string{"10.0.0.0/8"}, Except: []string{"bad"}}); err == nil {
		t.Error("expected error for invalid except CIDR")
	}
}

func TestPortSetAndJSON(t *testing.T) {
	raw := `[80, "https", "8000-8080", {"start": 9000, "end": 9005}]`
	var ranges []firecore.PortRange
	if err := json.Unmarshal([]byte(raw), &ranges); err != nil {
		t.Fatalf("Unmarshal PortRange: %v", err)
	}
	ps, err := firecore.NewPortSet(ranges)
	if err != nil {
		t.Fatalf("NewPortSet: %v", err)
	}

	for _, p := range []uint16{80, 443, 8000, 8042, 8080, 9000, 9005} {
		if !ps.Match(p) {
			t.Errorf("PortSet.Match(%d) = false; want true", p)
		}
	}
	for _, p := range []uint16{0, 81, 7999, 8081, 9006} {
		if ps.Match(p) {
			t.Errorf("PortSet.Match(%d) = true; want false", p)
		}
	}

	// Marshal round-trip
	encoded, err := json.Marshal(ranges)
	if err != nil {
		t.Fatalf("Marshal PortRange: %v", err)
	}
	var roundTrip []firecore.PortRange
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("Unmarshal roundTrip: %v", err)
	}
	if len(roundTrip) != len(ranges) {
		t.Fatalf("roundTrip len = %d; want %d", len(roundTrip), len(ranges))
	}

	if _, err := firecore.ParsePortRange("9000-8000"); err == nil {
		t.Error("expected error for reversed port range")
	}
}

func TestIPPortSetAndIfaceSet(t *testing.T) {
	ips, err := firecore.NewIPPortSet([]string{"8.8.8.8:53", "10.0.0.0/8,8000-8080", "192.168.1.1,https"})
	if err != nil {
		t.Fatalf("NewIPPortSet: %v", err)
	}
	if !ips.Match(netip.MustParseAddrPort("8.8.8.8:53")) {
		t.Error("expected 8.8.8.8:53 match")
	}
	if !ips.Match(netip.MustParseAddrPort("10.1.2.3:8050")) {
		t.Error("expected 10.1.2.3:8050 match")
	}
	if !ips.Match(netip.MustParseAddrPort("192.168.1.1:443")) {
		t.Error("expected 192.168.1.1:443 match")
	}
	if ips.Match(netip.MustParseAddrPort("10.1.2.3:9000")) {
		t.Error("unexpected 10.1.2.3:9000 match")
	}

	ifaces, err := firecore.NewIfaceSet([]string{"eth0", "wg0"})
	if err != nil {
		t.Fatalf("NewIfaceSet: %v", err)
	}
	if !ifaces.Match("eth0") || ifaces.Match("eth1") {
		t.Error("IfaceSet match mismatch")
	}
	for _, bad := range []string{"", "..", "eth/0", "eth 0", "0123456789abcdef"} {
		if _, err := firecore.NewIfaceSet([]string{bad}); err == nil {
			t.Errorf("expected error for invalid iface %q", bad)
		}
	}
}

func TestSetSnapshotImmutableCopy(t *testing.T) {
	snap, err := firecore.CompileSets(firecore.SetsConfig{
		IPSets: map[string]firecore.IPSetConfig{
			"backends": {Include: []string{"10.0.0.1"}},
		},
	})
	if err != nil {
		t.Fatalf("CompileSets: %v", err)
	}
	nextIPSet, _ := firecore.NewIPSet(firecore.IPSetConfig{Include: []string{"10.0.0.2"}})
	snap2, err := snap.WithIPSet("backends", nextIPSet)
	if err != nil {
		t.Fatalf("WithIPSet: %v", err)
	}
	if _, err := snap.WithIPSet("missing", nextIPSet); err == nil {
		t.Error("expected error for unknown set name")
	}

	eng, err := firecore.NewEngine(firecore.EngineConfig{
		DefaultAction: firecore.Drop,
		Sets: firecore.SetsConfig{
			IPSets: map[string]firecore.IPSetConfig{
				"backends": {Include: []string{"10.0.0.1"}},
			},
		},
		Tiers: []firecore.TierConfig{{
			Name: "main",
			Policies: []firecore.PolicyConfig{{
				Name: "allow-backends",
				Rules: []firecore.RuleConfig{{
					Name:   "r1",
					Action: firecore.Accept,
					Dst:    firecore.EndpointMatch{IPSets: []string{"backends"}},
				}},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	p1 := &firecore.Packet{Dst: netip.MustParseAddrPort("10.0.0.1:80")}
	p2 := &firecore.Packet{Dst: netip.MustParseAddrPort("10.0.0.2:80")}
	if got := eng.EvaluateFast(p1); got != firecore.Accept {
		t.Fatalf("p1 initial = %v; want accept", got)
	}
	if got := eng.EvaluateFastWithSets(p1, snap2); got != firecore.Drop {
		t.Fatalf("p1 on snap2 = %v; want drop", got)
	}
	if got := eng.EvaluateFastWithSets(p2, snap2); got != firecore.Accept {
		t.Fatalf("p2 on snap2 = %v; want accept", got)
	}
	// Original snapshot on eng must remain unchanged
	if got := eng.EvaluateFast(p1); got != firecore.Accept {
		t.Fatalf("p1 original after snap2 = %v; want accept", got)
	}
}
