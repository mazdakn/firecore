package hook

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/proto"
)

func TestConnectContextPacketOrientation(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddrPort("10.0.0.1:54321")
	dst := netip.MustParseAddrPort("198.51.100.10:443")
	ctx := ConnectContext{
		Protocol:    ProtocolSOCKS5,
		Source:      src,
		Destination: dst,
	}

	outPkt := ctx.Packet(ClientToRemote, []byte("hello"))
	if outPkt.Proto != proto.TCP {
		t.Fatalf("expected TCP proto, got %v", outPkt.Proto)
	}
	if outPkt.Src != src || outPkt.Dst != dst {
		t.Fatalf("client_to_remote endpoints = %v->%v, want %v->%v", outPkt.Src, outPkt.Dst, src, dst)
	}
	if outPkt.Size != 5 || !bytes.Equal(outPkt.Payload, []byte("hello")) {
		t.Fatalf("unexpected payload/size: %q (%d)", outPkt.Payload, outPkt.Size)
	}

	inPkt := ctx.Packet(RemoteToClient, []byte("ok"))
	if inPkt.Src != dst || inPkt.Dst != src {
		t.Fatalf("remote_to_client endpoints = %v->%v, want %v->%v", inPkt.Src, inPkt.Dst, dst, src)
	}
}

func TestFilterHookOnConnectAndPacketWrite(t *testing.T) {
	t.Parallel()

	engine := filter.New()
	dropPort, err := filter.NewRule(
		filter.WithName("drop-telnet"),
		filter.WithProto(proto.TCP),
		filter.WithDstPort(23),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("new rule: %v", err)
	}
	dropSecret, err := filter.NewRule(
		filter.WithName("drop-secret-payload"),
		filter.WithProto(proto.UDP),
		filter.WithPayload("forbidden"),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("new rule: %v", err)
	}
	if err := engine.AddRule(dropPort); err != nil {
		t.Fatalf("add rule: %v", err)
	}
	if err := engine.AddRule(dropSecret); err != nil {
		t.Fatalf("add rule: %v", err)
	}

	h := NewFilterHook(engine)
	if !h.HasOnConnect() || !h.HasOnPacketWrite() {
		t.Fatalf("expected filter hook to report connect and packet write support")
	}

	telnetCtx := ConnectContext{
		Protocol:    ProtocolSOCKS5,
		Source:      netip.MustParseAddrPort("10.0.0.2:12345"),
		Destination: netip.MustParseAddrPort("198.51.100.5:23"),
	}
	verdict, err := h.OnConnect(telnetCtx)
	if err != nil {
		t.Fatalf("OnConnect telnet: %v", err)
	}
	if verdict != filter.Drop {
		t.Fatalf("OnConnect telnet verdict = %v, want Drop", verdict)
	}

	httpsCtx := ConnectContext{
		Protocol:    ProtocolSOCKS5,
		Source:      netip.MustParseAddrPort("10.0.0.2:12345"),
		Destination: netip.MustParseAddrPort("198.51.100.5:443"),
	}
	verdict, err = h.OnConnect(httpsCtx)
	if err != nil {
		t.Fatalf("OnConnect https: %v", err)
	}
	if verdict != filter.Undecided {
		t.Fatalf("OnConnect https verdict = %v, want Undecided", verdict)
	}

	udpCtx := ConnectContext{
		Protocol:    ProtocolUDP,
		Source:      netip.MustParseAddrPort("10.0.0.2:5000"),
		Destination: netip.MustParseAddrPort("198.51.100.5:5353"),
	}
	res, err := h.OnPacketWrite(udpCtx, ClientToRemote, []byte("this is forbidden data"))
	if err != nil {
		t.Fatalf("OnPacketWrite forbidden: %v", err)
	}
	if res.Action != filter.Drop {
		t.Fatalf("OnPacketWrite forbidden action = %v, want Drop", res.Action)
	}

	res, err = h.OnPacketWrite(udpCtx, ClientToRemote, []byte("allowed data"))
	if err != nil {
		t.Fatalf("OnPacketWrite allowed: %v", err)
	}
	if res.Action == filter.Drop || string(res.Data) != "allowed data" {
		t.Fatalf("unexpected allowed result: %+v", res)
	}
}

type stubHook struct {
	onConnect     func(ConnectContext) (filter.Action, error)
	onPacketWrite func(ConnectContext, Direction, []byte) (PacketWriteResult, error)
}

func (s stubHook) HasOnConnect() bool     { return s.onConnect != nil }
func (s stubHook) HasOnPacketWrite() bool { return s.onPacketWrite != nil }
func (s stubHook) OnConnect(ctx ConnectContext) (filter.Action, error) {
	return s.onConnect(ctx)
}
func (s stubHook) OnPacketWrite(ctx ConnectContext, dir Direction, data []byte) (PacketWriteResult, error) {
	return s.onPacketWrite(ctx, dir, data)
}

func TestChainComposesHooksAndShortCircuitsOnDrop(t *testing.T) {
	t.Parallel()

	if Chain(nil, nil) != nil {
		t.Fatalf("expected nil from empty Chain")
	}

	secondCalled := false
	rewrite := stubHook{
		onConnect: func(ConnectContext) (filter.Action, error) { return filter.Accept, nil },
		onPacketWrite: func(ctx ConnectContext, _ Direction, data []byte) (PacketWriteResult, error) {
			return PacketWriteResult{
				Data:        bytes.ToUpper(data),
				Destination: netip.MustParseAddrPort("10.0.0.99:9000"),
			}, nil
		},
	}
	appendSuffix := stubHook{
		onPacketWrite: func(ctx ConnectContext, _ Direction, data []byte) (PacketWriteResult, error) {
			secondCalled = true
			return PacketWriteResult{
				Data:        append(bytes.Clone(data), '!'),
				Destination: ctx.Destination,
			}, nil
		},
	}

	chained := Chain(nil, rewrite, appendSuffix)
	ctx := ConnectContext{
		Protocol:    ProtocolUDP,
		Destination: netip.MustParseAddrPort("127.0.0.1:8080"),
	}

	verdict, err := chained.OnConnect(ctx)
	if err != nil || verdict != filter.Accept {
		t.Fatalf("chained OnConnect = (%v, %v), want (Accept, nil)", verdict, err)
	}

	res, err := chained.OnPacketWrite(ctx, ClientToRemote, []byte("hello"))
	if err != nil {
		t.Fatalf("chained OnPacketWrite: %v", err)
	}
	if !secondCalled || string(res.Data) != "HELLO!" || res.Destination != netip.MustParseAddrPort("10.0.0.99:9000") {
		t.Fatalf("unexpected chained result: %+v (secondCalled=%v)", res, secondCalled)
	}

	// Verify short-circuit on Drop.
	droppedNext := false
	dropper := stubHook{
		onConnect: func(ConnectContext) (filter.Action, error) { return filter.Drop, nil },
		onPacketWrite: func(ConnectContext, Direction, []byte) (PacketWriteResult, error) {
			return PacketWriteResult{Action: filter.Drop}, nil
		},
	}
	afterDrop := stubHook{
		onConnect: func(ConnectContext) (filter.Action, error) {
			droppedNext = true
			return filter.Accept, nil
		},
		onPacketWrite: func(ctx ConnectContext, _ Direction, data []byte) (PacketWriteResult, error) {
			droppedNext = true
			return PacketWriteResult{Data: data, Destination: ctx.Destination}, nil
		},
	}

	short := Chain(dropper, afterDrop)
	if v, err := short.OnConnect(ctx); err != nil || v != filter.Drop {
		t.Fatalf("short OnConnect = (%v, %v), want (Drop, nil)", v, err)
	}
	if r, err := short.OnPacketWrite(ctx, ClientToRemote, []byte("x")); err != nil || r.Action != filter.Drop {
		t.Fatalf("short OnPacketWrite = (%+v, %v), want Drop", r, err)
	}
	if droppedNext {
		t.Fatalf("expected hook after dropper not to be called")
	}
}
