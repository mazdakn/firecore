package filter_test

import (
	"testing"

	"github.com/mazdakn/firecore/conntrack"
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

func mustParseConnState(t *testing.T, raw string) conntrack.State {
	t.Helper()

	state, err := conntrack.ParseState(raw)
	if err != nil {
		t.Fatalf("parse conntrack state %q: %v", raw, err)
	}
	return state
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

func newEngine(t testing.TB, opts ...filter.Option) *filter.Engine {
	t.Helper()
	e, err := filter.New(opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestStatefulPolicyAcrossPublicPackages(t *testing.T) {
	accept := mustParseAction(t, "accept")
	drop := mustParseAction(t, "drop")
	tcp := mustParseProto(t, "tcp")
	udp := mustParseProto(t, "udp")
	stateEstablished := mustParseConnState(t, "established")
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

	allowEstablished, err := filter.NewRule(
		filter.WithName("allow-established"),
		filter.WithConnState(stateEstablished),
		filter.WithProto(tcp),
		filter.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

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

	engine := newEngine(t, filter.WithConntrack())
	for _, r := range []*filter.Rule{allowEstablished, allowAdminWeb, allowDNS, dropAll} {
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
	reply := mustNewPacket(t,
		packet.WithName("admin-reply"),
		packet.WithSrcAddr("172.16.0.10"),
		packet.WithDstAddr("10.1.2.3"),
		packet.WithEgressIface("mgmt0"),
		packet.WithProto(tcp),
		packet.WithSrcPort(https.Resolve()),
		packet.WithDstPort(42424),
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
	replyResult, err := engine.Evaluate(reply)
	if err != nil {
		t.Fatalf("Evaluate(reply) unexpected error: %v", err)
	}
	dnsQueryResult, err := engine.Evaluate(dnsQuery)
	if err != nil {
		t.Fatalf("Evaluate(dnsQuery) unexpected error: %v", err)
	}
	outsiderResult, err := engine.Evaluate(outsider)
	if err != nil {
		t.Fatalf("Evaluate(outsider) unexpected error: %v", err)
	}

	if requestResult.ConnState != conntrack.StateNew {
		t.Errorf("requestResult.ConnState = %v; want %v", requestResult.ConnState, conntrack.StateNew)
	}
	expectMatchResult(t, requestResult, accept, "allow-admin-web")
	if len(requestResult.Trace) != 2 {
		t.Fatalf("len(requestResult.Trace) = %d; want 2", len(requestResult.Trace))
	}
	if requestResult.Trace[0].Name != "allow-established" {
		t.Errorf("requestResult.Trace[0].Name = %q; want allow-established", requestResult.Trace[0].Name)
	}
	if requestResult.Trace[1].Name != "allow-admin-web" {
		t.Errorf("requestResult.Trace[1].Name = %q; want allow-admin-web", requestResult.Trace[1].Name)
	}

	if replyResult.ConnState != stateEstablished {
		t.Errorf("replyResult.ConnState = %v; want %v", replyResult.ConnState, stateEstablished)
	}
	expectMatchResult(t, replyResult, accept, "allow-established")
	if len(replyResult.Trace) != 1 {
		t.Fatalf("len(replyResult.Trace) = %d; want 1", len(replyResult.Trace))
	}
	if replyResult.Trace[0].Name != "allow-established" {
		t.Errorf("replyResult.Trace[0].Name = %q; want allow-established", replyResult.Trace[0].Name)
	}

	if dnsQueryResult.ConnState != conntrack.StateNew {
		t.Errorf("dnsQueryResult.ConnState = %v; want %v", dnsQueryResult.ConnState, conntrack.StateNew)
	}
	expectMatchResult(t, dnsQueryResult, accept, "allow-public-dns")
	if len(dnsQueryResult.Trace) != 3 {
		t.Fatalf("len(dnsQueryResult.Trace) = %d; want 3", len(dnsQueryResult.Trace))
	}
	if dnsQueryResult.Trace[2].Name != "allow-public-dns" {
		t.Errorf("dnsQueryResult.Trace[2].Name = %q; want allow-public-dns", dnsQueryResult.Trace[2].Name)
	}

	expectMatchResult(t, outsiderResult, drop, "drop-all")
	if len(outsiderResult.Trace) != 4 {
		t.Fatalf("len(outsiderResult.Trace) = %d; want 4", len(outsiderResult.Trace))
	}
	if outsiderResult.Trace[3].Name != "drop-all" {
		t.Errorf("outsiderResult.Trace[3].Name = %q; want drop-all", outsiderResult.Trace[3].Name)
	}

	if got := allowAdminWeb.PacketCount(); got != 1 {
		t.Errorf("allowAdminWeb.PacketCount() = %d; want 1", got)
	}
	if got := allowEstablished.PacketCount(); got != 1 {
		t.Errorf("allowEstablished.PacketCount() = %d; want 1", got)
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

	engine := newEngine(t)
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
