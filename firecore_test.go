package firecore

import (
	"fmt"
	"testing"

	"github.com/mazdakn/firecore/conntrack"
	"github.com/mazdakn/firecore/packet"
	"github.com/mazdakn/firecore/proto"
)

func expectMatchResult(t *testing.T, result *Result, expectedVerdict Action, expectedRule string) {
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

func newRule(opts ...RuleOption) *Rule {
	r, err := NewRule(opts...)
	if err != nil {
		panic(fmt.Sprintf("NewRule: %v", err))
	}
	return r
}

func newEngine(opts ...Option) *Engine {
	e, err := New(opts...)
	if err != nil {
		panic(fmt.Sprintf("New: %v", err))
	}
	return e
}

func TestNew(t *testing.T) {
	engine, err := New()
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	if engine == nil {
		t.Fatal("New() returned nil engine")
	}
	if engine.Rules != nil {
		t.Errorf("engine.Rules = %v; want nil", engine.Rules)
	}
	if engine.tracker != nil {
		t.Errorf("engine.tracker = %v; want nil", engine.tracker)
	}
}

func TestNewAppliesOptions(t *testing.T) {
	engine, err := New(WithConntrack())
	if err != nil {
		t.Fatalf("New(WithConntrack()) unexpected error: %v", err)
	}
	if engine.Rules != nil {
		t.Errorf("engine.Rules = %v; want nil", engine.Rules)
	}
	if engine.tracker == nil {
		t.Errorf("engine.tracker = nil; want non-nil")
	}
}

func TestNewNilOptionFails(t *testing.T) {
	engine, err := New(nil)
	if err == nil {
		t.Fatal("New(nil) expected error, got nil")
	}
	if engine != nil {
		t.Errorf("New(nil) expected nil engine, got %v", engine)
	}
}

func TestAddRuleSortAscending(t *testing.T) {
	engine := newEngine()

	rule1 := newRule(WithName("rule1"), WithOrder(10), WithAction(Accept))
	rule2 := newRule(WithName("rule2"), WithOrder(30), WithAction(Accept))
	rule3 := newRule(WithName("rule3"), WithOrder(20), WithAction(Accept))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule3); err != nil {
		t.Fatalf("AddRule(rule3) unexpected error: %v", err)
	}

	if len(engine.Rules) != 3 {
		t.Fatalf("len(engine.Rules) = %d; want 3", len(engine.Rules))
	}
	if engine.Rules[0].Order != 10 {
		t.Errorf("engine.Rules[0].Order = %d; want 10", engine.Rules[0].Order)
	}
	if engine.Rules[1].Order != 20 {
		t.Errorf("engine.Rules[1].Order = %d; want 20", engine.Rules[1].Order)
	}
	if engine.Rules[2].Order != 30 {
		t.Errorf("engine.Rules[2].Order = %d; want 30", engine.Rules[2].Order)
	}
}

func TestAddRuleSortStableForEqualOrders(t *testing.T) {
	engine := newEngine()

	rule1 := newRule(WithName("rule1"), WithAction(Accept))
	rule2 := newRule(WithName("rule2"), WithAction(Drop))
	rule3 := newRule(WithName("rule3"), WithAction(Accept))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule3); err != nil {
		t.Fatalf("AddRule(rule3) unexpected error: %v", err)
	}

	if len(engine.Rules) != 3 {
		t.Fatalf("len(engine.Rules) = %d; want 3", len(engine.Rules))
	}
	if engine.Rules[0].Name != "rule1" {
		t.Errorf("engine.Rules[0].Name = %q; want rule1", engine.Rules[0].Name)
	}
	if engine.Rules[1].Name != "rule2" {
		t.Errorf("engine.Rules[1].Name = %q; want rule2", engine.Rules[1].Name)
	}
	if engine.Rules[2].Name != "rule3" {
		t.Errorf("engine.Rules[2].Name = %q; want rule3", engine.Rules[2].Name)
	}
}

func TestAddRuleNilFails(t *testing.T) {
	engine := newEngine()
	if err := engine.AddRule(nil); err == nil {
		t.Fatal("AddRule(nil) expected error, got nil")
	}
}

func TestAddRuleDuplicateNameFails(t *testing.T) {
	engine := newEngine()
	rule1 := newRule(WithName("dup"), WithAction(Accept))
	rule2 := newRule(WithName("dup"), WithAction(Drop))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err == nil {
		t.Fatal("AddRule(rule2) expected error for duplicate name, got nil")
	}
	if len(engine.Rules) != 1 {
		t.Errorf("len(engine.Rules) = %d; want 1", len(engine.Rules))
	}
}

func TestAddRuleAllowsRepeatedAnonymousRules(t *testing.T) {
	engine := newEngine()
	rule1 := newRule(WithAction(Accept))
	rule2 := newRule(WithAction(Drop))

	if err := engine.AddRule(rule1); err != nil {
		t.Fatalf("AddRule(rule1) unexpected error: %v", err)
	}
	if err := engine.AddRule(rule2); err != nil {
		t.Fatalf("AddRule(rule2) unexpected error: %v", err)
	}
	if len(engine.Rules) != 2 {
		t.Errorf("len(engine.Rules) = %d; want 2", len(engine.Rules))
	}
}

func TestEvaluateNilPacketFails(t *testing.T) {
	engine := newEngine()
	result, err := engine.Evaluate(nil)
	if err == nil {
		t.Fatal("Evaluate(nil) expected error, got nil")
	}
	if result != nil {
		t.Errorf("Evaluate(nil) expected nil result, got %v", result)
	}
}

func TestEvaluateUsesAscendingRuleOrder(t *testing.T) {
	engine := newEngine()

	highOrderDrop := newRule(WithName("high-drop"), WithOrder(100), WithAction(Drop),
		WithProto(proto.TCP), WithDstPort(80))
	lowOrderAccept := newRule(WithName("low-accept"), WithOrder(1), WithAction(Accept),
		WithProto(proto.TCP), WithDstPort(80))

	if err := engine.AddRule(highOrderDrop); err != nil {
		t.Fatalf("AddRule(highOrderDrop) unexpected error: %v", err)
	}
	if err := engine.AddRule(lowOrderAccept); err != nil {
		t.Fatalf("AddRule(lowOrderAccept) unexpected error: %v", err)
	}

	pkt := mustNewPacket(t,
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(12345),
		packet.WithDstPort(80),
	)
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("engine.Evaluate unexpected error: %v", err)
	}
	expectMatchResult(t, result, Accept, "low-accept")
	if len(result.Trace) != 1 {
		t.Fatalf("len(result.Trace) = %d; want 1", len(result.Trace))
	}
}

func TestEvaluateTracksEstablishedFlows(t *testing.T) {
	engine := newEngine(WithConntrack())
	if err := engine.AddRule(newRule(
		WithName("allow-new-http"),
		WithConnState(conntrack.StateNew),
		WithDstPort(80),
		WithProto(proto.TCP),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}
	if err := engine.AddRule(newRule(
		WithName("allow-established"),
		WithConnState(conntrack.StateEstablished),
		WithProto(proto.TCP),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}

	request := mustNewPacket(t,
		packet.WithName("request"),
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(12345),
		packet.WithDstPort(80),
	)
	reply := mustNewPacket(t,
		packet.WithName("reply"),
		packet.WithSrcAddr("1.1.1.1"),
		packet.WithDstAddr("10.0.0.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(80),
		packet.WithDstPort(12345),
	)

	requestResult, err := engine.Evaluate(request)
	if err != nil {
		t.Fatalf("Evaluate(request) unexpected error: %v", err)
	}
	replyResult, err := engine.Evaluate(reply)
	if err != nil {
		t.Fatalf("Evaluate(reply) unexpected error: %v", err)
	}

	if requestResult.ConnState == nil || *requestResult.ConnState != conntrack.StateNew {
		t.Errorf("requestResult.ConnState = %v; want %v", requestResult.ConnState, conntrack.StateNew)
	}
	expectMatchResult(t, requestResult, Accept, "allow-new-http")

	if replyResult.ConnState == nil || *replyResult.ConnState != conntrack.StateEstablished {
		t.Errorf("replyResult.ConnState = %v; want %v", replyResult.ConnState, conntrack.StateEstablished)
	}
	expectMatchResult(t, replyResult, Accept, "allow-established")
}

func TestEvaluateWithoutConntrackDisablesStatefulMatching(t *testing.T) {
	engine := newEngine()
	if err := engine.AddRule(newRule(
		WithName("allow-new-http"),
		WithConnState(conntrack.StateNew),
		WithDstPort(80),
		WithProto(proto.TCP),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}
	if err := engine.AddRule(newRule(
		WithName("allow-established"),
		WithConnState(conntrack.StateEstablished),
		WithProto(proto.TCP),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}

	request := mustNewPacket(t,
		packet.WithName("request"),
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(12345),
		packet.WithDstPort(80),
	)
	reply := mustNewPacket(t,
		packet.WithName("reply"),
		packet.WithSrcAddr("1.1.1.1"),
		packet.WithDstAddr("10.0.0.1"),
		packet.WithProto(proto.TCP),
		packet.WithSrcPort(80),
		packet.WithDstPort(12345),
	)

	requestResult, err := engine.Evaluate(request)
	if err != nil {
		t.Fatalf("Evaluate(request) unexpected error: %v", err)
	}
	replyResult, err := engine.Evaluate(reply)
	if err != nil {
		t.Fatalf("Evaluate(reply) unexpected error: %v", err)
	}

	if requestResult.ConnState != nil {
		t.Errorf("requestResult.ConnState = %v; want nil", *requestResult.ConnState)
	}
	expectMatchResult(t, requestResult, Accept, "allow-new-http")

	if replyResult.ConnState != nil {
		t.Errorf("replyResult.ConnState = %v; want nil", *replyResult.ConnState)
	}
	if replyResult.Verdict != Undecided {
		t.Errorf("replyResult.Verdict = %v; want %v", replyResult.Verdict, Undecided)
	}
	if len(replyResult.Trace) != 2 {
		t.Fatalf("len(replyResult.Trace) = %d; want 2", len(replyResult.Trace))
	}
}

func TestEvaluateUndecidedWhenNoRuleMatches(t *testing.T) {
	engine := newEngine()
	if err := engine.AddRule(newRule(
		WithName("allow-https"),
		WithProto(proto.TCP),
		WithDstPort(443),
		WithAction(Accept),
	)); err != nil {
		t.Fatalf("AddRule unexpected error: %v", err)
	}

	pkt := mustNewPacket(t,
		packet.WithSrcAddr("10.0.0.1"),
		packet.WithDstAddr("1.1.1.1"),
		packet.WithProto(proto.TCP),
		packet.WithDstPort(80),
	)
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate unexpected error: %v", err)
	}
	if result.Verdict != Undecided {
		t.Errorf("result.Verdict = %v; want %v", result.Verdict, Undecided)
	}
	if len(result.Trace) != 1 || result.Trace[0].Name != "allow-https" {
		t.Errorf("result.Trace = %v; want [allow-https]", result.Trace)
	}
}

func TestEvaluateEmptyEngineReturnsUndecided(t *testing.T) {
	engine := newEngine()
	pkt := mustNewPacket(t, packet.WithSrcAddr("10.0.0.1"), packet.WithDstAddr("1.1.1.1"))
	result, err := engine.Evaluate(pkt)
	if err != nil {
		t.Fatalf("Evaluate unexpected error: %v", err)
	}
	if result.Verdict != Undecided {
		t.Errorf("result.Verdict = %v; want %v", result.Verdict, Undecided)
	}
	if len(result.Trace) != 0 {
		t.Errorf("len(result.Trace) = %d; want 0", len(result.Trace))
	}
}
