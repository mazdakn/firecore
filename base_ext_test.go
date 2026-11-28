package firecore_test

import (
	"testing"

	firecore "github.com/mazdakn/firecore"
	"github.com/mazdakn/firecore/conntrack"
	"github.com/mazdakn/firecore/packet"
	"github.com/mazdakn/firecore/port"
	"github.com/mazdakn/firecore/proto"
	"github.com/mazdakn/firecore/set"
)

func expectMatchResult(t *testing.T, result *firecore.Result, expectedVerdict firecore.Action, expectedRule string) {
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

func mustParseAction(t *testing.T, raw string) firecore.Action {
	t.Helper()

	action, err := firecore.ParseAction(raw)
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
	return *p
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
	return *p
}

func mustAddToSet(t *testing.T, s interface{ Add(any) error }, value any) {
	t.Helper()

	if err := s.Add(value); err != nil {
		t.Fatalf("add %v to set: %v", value, err)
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

func newEngine(t testing.TB, opts ...firecore.Option) *firecore.Engine {
	t.Helper()
	e, err := firecore.New(opts...)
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
	mustAddToSet(t, adminSources, "10.0.0.0/8")

	mgmtIfaces := set.NewIfaceSet()
	mustAddToSet(t, mgmtIfaces, "mgmt0")

	webPorts := set.NewPortSet()
	mustAddToSet(t, webPorts, "http")
	mustAddToSet(t, webPorts, https)

	dnsTargets := set.NewIPPortSet()
	mustAddToSet(t, dnsTargets, "8.8.8.8,53")

	allowEstablished, err := firecore.NewRule(
		firecore.WithName("allow-established"),
		firecore.WithConnState(stateEstablished),
		firecore.WithProto(tcp),
		firecore.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowAdminWeb, err := firecore.NewRule(
		firecore.WithName("allow-admin-web"),
		firecore.WithSrcSet(adminSources),
		firecore.WithSrcSet(mgmtIfaces),
		firecore.WithDstSet(webPorts),
		firecore.WithProto(tcp),
		firecore.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowDNS, err := firecore.NewRule(
		firecore.WithName("allow-public-dns"),
		firecore.WithDstSet(dnsTargets),
		firecore.WithProto(udp),
		firecore.WithAction(accept),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	dropAll, err := firecore.NewRule(
		firecore.WithName("drop-all"),
		firecore.WithAction(drop),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	engine := newEngine(t, firecore.WithConntrack())
	for _, r := range []*firecore.Rule{allowEstablished, allowAdminWeb, allowDNS, dropAll} {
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

	if requestResult.ConnState == nil || *requestResult.ConnState != conntrack.StateNew {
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

	if replyResult.ConnState == nil || *replyResult.ConnState != stateEstablished {
		t.Errorf("replyResult.ConnState = %v; want %v", replyResult.ConnState, stateEstablished)
	}
	expectMatchResult(t, replyResult, accept, "allow-established")
	if len(replyResult.Trace) != 1 {
		t.Fatalf("len(replyResult.Trace) = %d; want 1", len(replyResult.Trace))
	}
	if replyResult.Trace[0].Name != "allow-established" {
		t.Errorf("replyResult.Trace[0].Name = %q; want allow-established", replyResult.Trace[0].Name)
	}

	if dnsQueryResult.ConnState == nil || *dnsQueryResult.ConnState != conntrack.StateNew {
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
	mustAddToSet(t, trustedSources, "192.0.2.0/24")

	// Add higher-order drop rule before lower-order accept rule to verify
	// Engine.AddRule sorts rules by ascending Order.
	dropApp, err := firecore.NewRule(
		firecore.WithName("drop-app"),
		firecore.WithOrder(20),
		firecore.WithDstPort(appPort.Resolve()),
		firecore.WithProto(tcp),
		firecore.WithAction(drop),
	)
	if err != nil {
		t.Fatalf("NewRule unexpected error: %v", err)
	}

	allowTrustedApp, err := firecore.NewRule(
		firecore.WithName("allow-trusted-app"),
		firecore.WithOrder(10),
		firecore.WithSrcSet(trustedSources),
		firecore.WithDstPort(appPort.Resolve()),
		firecore.WithProto(tcp),
		firecore.WithAction(accept),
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
	if unmatchedResult.Verdict != firecore.Undecided {
		t.Errorf("unmatchedResult.Verdict = %v; want %v", unmatchedResult.Verdict, firecore.Undecided)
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
