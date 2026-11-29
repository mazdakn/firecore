package filter_test

import (
	"testing"

	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/packet"
	"github.com/mazdakn/firecore/port"
	"github.com/mazdakn/firecore/proto"
	"github.com/mazdakn/firecore/set"
)

func expectMatchResult(t *testing.T, result *filter.Result, expectedVerdict filter.Action, expectedRule string) {
	t.Helper()
	if result.Verdict != expectedVerdict {
		t.Errorf("expected verdict %v, got %v", expectedVerdict, result.Verdict)
	}
	if len(result.Trace) == 0 {
		t.Fatal("expected non-empty trace")
	}
	if last := result.Trace[len(result.Trace)-1].Name; last != expectedRule {
		t.Errorf("expected last trace rule %q, got %q", expectedRule, last)
	}
}

func mustParseAction(t *testing.T, raw string) filter.Action {
	t.Helper()

	action, err := filter.ParseAction(raw)
	if err != nil {
		t.Fatalf("parse action %q: %v", raw, err)
	}
	return action
}

func mustParseProto(t *testing.T, raw string) proto.Proto {
	t.Helper()

	p, err := proto.Parse(raw)
	if err != nil {
		t.Fatalf("parse proto %q: %v", raw, err)
	}
	return p
}

func mustParsePort(t *testing.T, raw string) port.Port {
	t.Helper()

	p, err := port.Parse(raw)
	if err != nil {
		t.Fatalf("parse port %q: %v", raw, err)
	}
	return p
}

func mustAddToSet(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("add to set: %v", err)
	}
}

func mustNewPacket(t testing.TB, opts ...packet.Option) *packet.Packet {
	t.Helper()
	pkt, err := packet.New(opts...)
	if err != nil {
		t.Fatalf("packet.New: %v", err)
	}
	return pkt
}

func TestPolicyAcrossPublicPackages(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	udp := mustParseProto(t, "udp")
	https := mustParsePort(t, "https")

	adminSources := set.NewIPSet()
	mustAddToSet(t, adminSources.Add("10.0.0.0/8"))

	mgmtIfaces := set.NewIfaceSet()
	mustAddToSet(t, mgmtIfaces.Add("mgmt0"))

	webPorts := set.NewPortSet()
	mustAddToSet(t, webPorts.Add("http"))
	mustAddToSet(t, webPorts.Add(https))

	dnsTargets := set.NewIPPortSet()
	mustAddToSet(t, dnsTargets.Add("8.8.8.8,53"))

	allowAdminWeb, err := filter.NewRule(
		filter.WithName("allow-admin-web"),
		filter.WithSrcSet(adminSources),
		filter.WithSrcSet(mgmtIfaces),
		filter.WithDstSet(webPorts),
		filter.WithProto(tcp),
		filter.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowDNS, err := filter.NewRule(
		filter.WithName("allow-public-dns"),
		filter.WithDstSet(dnsTargets),
		filter.WithProto(udp),
		filter.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	dropAll, err := filter.NewRule(
		filter.WithName("drop-all"),
		filter.WithAction(drop),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	engine := filter.New()
	for _, r := range []*filter.Rule{allowAdminWeb, allowDNS, dropAll} {
		if err := engine.AddRule(r); err != nil {
			t.Fatalf("AddRule(%s) unexpected error: %v", r.Name, err)
		}
	}

	request := mustNewPacket(t,
		packet.WithName("admin-request"),
		packet.WithSrcAddr("10.1.2.3"),
		packet.WithDstAddr("172.16.0.10"),
		packet.WithIngressIface("mgmt0"),
		packet.WithProto(tcp),
		packet.WithSrcPort(42424),
		packet.WithDstPort(https.Resolve()),
	)
	dnsQuery := mustNewPacket(t,
		packet.WithName("dns-query"),
		packet.WithSrcAddr("192.0.2.10"),
		packet.WithDstAddr("8.8.8.8"),
		packet.WithProto(udp),
		packet.WithSrcPort(53000),
		packet.WithDstPort(53),
	)
	outsider := mustNewPacket(t,
		packet.WithName("outsider"),
		packet.WithSrcAddr("192.0.2.11"),
		packet.WithDstAddr("172.16.0.10"),
		packet.WithIngressIface("eth0"),
		packet.WithProto(tcp),
		packet.WithSrcPort(41000),
		packet.WithDstPort(443),
	)

	requestResult, err := engine.Evaluate(request)
	if err != nil {
		t.Fatalf("Evaluate(request) unexpected error: %v", err)
	}
	dnsQueryResult, err := engine.Evaluate(dnsQuery)
	if err != nil {
		t.Fatalf("Evaluate(dnsQuery) unexpected error: %v", err)
	}
	outsiderResult, err := engine.Evaluate(outsider)
	if err != nil {
		t.Fatalf("Evaluate(outsider) unexpected error: %v", err)
	}

	expectMatchResult(t, requestResult, accept, "allow-admin-web")
	if len(requestResult.Trace) != 1 {
		t.Fatalf("len(requestResult.Trace) = %d; want 1", len(requestResult.Trace))
	}

	expectMatchResult(t, dnsQueryResult, accept, "allow-public-dns")
	if len(dnsQueryResult.Trace) != 2 {
		t.Fatalf("len(dnsQueryResult.Trace) = %d; want 2", len(dnsQueryResult.Trace))
	}

	expectMatchResult(t, outsiderResult, drop, "drop-all")
	if len(outsiderResult.Trace) != 3 {
		t.Fatalf("len(outsiderResult.Trace) = %d; want 3", len(outsiderResult.Trace))
	}

	if got := allowAdminWeb.PacketCount(); got != 1 {
		t.Errorf("allowAdminWeb.PacketCount() = %d; want 1", got)
	}
	if got := allowDNS.PacketCount(); got != 1 {
		t.Errorf("allowDNS.PacketCount() = %d; want 1", got)
	}
	if got := dropAll.PacketCount(); got != 1 {
		t.Errorf("dropAll.PacketCount() = %d; want 1", got)
	}
}

func TestOrderedRulesAndUndecidedVerdict(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	appPort := mustParsePort(t, "8080")

	trustedSources := set.NewIPSet()
	mustAddToSet(t, trustedSources.Add("192.0.2.0/24"))

	// Add higher-order drop rule before lower-order accept rule to verify
	// Engine.AddRule sorts rules by ascending Order.
	dropApp, err := filter.NewRule(
		filter.WithName("drop-app"),
		filter.WithOrder(20),
		filter.WithDstPort(appPort.Resolve()),
		filter.WithProto(tcp),
		filter.WithAction(drop),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowTrustedApp, err := filter.NewRule(
		filter.WithName("allow-trusted-app"),
		filter.WithOrder(10),
		filter.WithSrcSet(trustedSources),
		filter.WithDstPort(appPort.Resolve()),
		filter.WithProto(tcp),
		filter.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	engine := filter.New()
	if err := engine.AddRule(dropApp); err != nil {
		t.Fatalf("AddRule(dropApp) unexpected error: %v", err)
	}
	if err := engine.AddRule(allowTrustedApp); err != nil {
		t.Fatalf("AddRule(allowTrustedApp) unexpected error: %v", err)
	}

	trustedPkt := mustNewPacket(t,
		packet.WithSrcAddr("192.0.2.25"),
		packet.WithDstAddr("198.51.100.10"),
		packet.WithProto(tcp),
		packet.WithSrcPort(45000),
		packet.WithDstPort(appPort.Resolve()),
	)
	unmatchedPkt := mustNewPacket(t,
		packet.WithSrcAddr("198.51.100.5"),
		packet.WithDstAddr("198.51.100.10"),
		packet.WithProto(tcp),
		packet.WithSrcPort(45001),
		packet.WithDstPort(9090),
	)

	trustedResult, err := engine.Evaluate(trustedPkt)
	if err != nil {
		t.Fatalf("Evaluate(trustedPkt) unexpected error: %v", err)
	}
	expectMatchResult(t, trustedResult, accept, "allow-trusted-app")
	if len(trustedResult.Trace) != 1 {
		t.Fatalf("len(trustedResult.Trace) = %d; want 1", len(trustedResult.Trace))
	}

	unmatchedResult, err := engine.Evaluate(unmatchedPkt)
	if err != nil {
		t.Fatalf("Evaluate(unmatchedPkt) unexpected error: %v", err)
	}
	if unmatchedResult.Verdict != filter.Undecided {
		t.Errorf("unmatchedResult.Verdict = %v; want %v", unmatchedResult.Verdict, filter.Undecided)
	}
	if len(unmatchedResult.Trace) != 2 {
		t.Fatalf("len(unmatchedResult.Trace) = %d; want 2", len(unmatchedResult.Trace))
	}

	if got := allowTrustedApp.PacketCount(); got != 1 {
		t.Errorf("allowTrustedApp.PacketCount() = %d; want 1", got)
	}
	if got := dropApp.PacketCount(); got != 0 {
		t.Errorf("dropApp.PacketCount() = %d; want 0", got)
	}
}
