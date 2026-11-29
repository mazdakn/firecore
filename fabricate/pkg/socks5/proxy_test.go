package socks5

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	luaHooks "github.com/mazdakn/firecore/fabricate/pkg/lua"
	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/proto"
	gosocks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

type closeBuffer struct {
	bytes.Buffer
	closed bool
}

func (b *closeBuffer) CloseWrite() error {
	b.closed = true
	return nil
}

type stubAddr struct {
	network string
	address string
}

func (a stubAddr) Network() string {
	return a.network
}

func (a stubAddr) String() string {
	return a.address
}

func TestProxyWithPacketHook(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "hooks.lua")
	script := `
function on_packet_write(ctx)
	return string.upper(ctx.data)
end
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	runner, err := luaHooks.NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner: %v", err)
	}
	defer runner.Close()

	var dst closeBuffer
	if err := proxyWithPacketHook(&dst, bytes.NewBufferString("hello"), runner, hook.ConnectContext{}, hook.ClientToRemote); err != nil {
		t.Fatalf("proxy with packet hook: %v", err)
	}

	if got := dst.String(); got != "HELLO" {
		t.Fatalf("unexpected proxied payload: %q", got)
	}
	if !dst.closed {
		t.Fatalf("expected close write to be called")
	}
}

func TestProxyWithFilterHook(t *testing.T) {
	t.Parallel()

	engine := filter.New()
	dropRule, err := filter.NewRule(
		filter.WithProto(proto.TCP),
		filter.WithPayload("secret"),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("new rule: %v", err)
	}
	if err := engine.AddRule(dropRule); err != nil {
		t.Fatalf("add rule: %v", err)
	}

	connCtx := hook.ConnectContext{
		Protocol:    hook.ProtocolSOCKS5,
		Source:      netip.MustParseAddrPort("10.0.0.1:50000"),
		Destination: netip.MustParseAddrPort("198.51.100.2:443"),
	}

	var droppedDst closeBuffer
	if err := proxyWithPacketHook(&droppedDst, bytes.NewBufferString("top-secret"), hook.NewFilterHook(engine), connCtx, hook.ClientToRemote); err != nil {
		t.Fatalf("proxy dropped payload: %v", err)
	}
	if droppedDst.Len() != 0 {
		t.Fatalf("expected payload to be dropped, got %q", droppedDst.String())
	}

	var allowedDst closeBuffer
	if err := proxyWithPacketHook(&allowedDst, bytes.NewBufferString("public"), hook.NewFilterHook(engine), connCtx, hook.ClientToRemote); err != nil {
		t.Fatalf("proxy allowed payload: %v", err)
	}
	if got := allowedDst.String(); got != "public" {
		t.Fatalf("expected allowed payload %q, got %q", "public", got)
	}
}

func TestNewConnectContextWithIPDestinationAndAuth(t *testing.T) {
	request := &gosocks5.Request{
		Request:    statute.Request{Command: statute.CommandConnect},
		RemoteAddr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.10:54321")),
		DestAddr: &statute.AddrSpec{
			IP:   netip.MustParseAddr("198.51.100.22").AsSlice(),
			Port: 443,
		},
		AuthContext: &gosocks5.AuthContext{
			Method: statute.MethodUserPassAuth,
			Payload: map[string]string{
				"username": "alice",
				"password": "secret",
			},
		},
	}

	ctx := newConnectContext(request)

	if ctx.Protocol != hook.ProtocolSOCKS5 {
		t.Fatalf("expected protocol %q, got %q", hook.ProtocolSOCKS5, ctx.Protocol)
	}
	if ctx.Source != netip.MustParseAddrPort("203.0.113.10:54321") {
		t.Fatalf("expected source %v, got %v", "203.0.113.10:54321", ctx.Source)
	}
	if ctx.Destination != netip.MustParseAddrPort("198.51.100.22:443") {
		t.Fatalf("expected destination %v, got %v", "198.51.100.22:443", ctx.Destination)
	}
	if ctx.Command != statute.CommandConnect {
		t.Fatalf("expected command %d, got %d", statute.CommandConnect, ctx.Command)
	}
	if ctx.AuthMethod != statute.MethodUserPassAuth {
		t.Fatalf("expected auth method %d, got %d", statute.MethodUserPassAuth, ctx.AuthMethod)
	}
	if ctx.AuthUsername != "alice" {
		t.Fatalf("expected auth username %q, got %q", "alice", ctx.AuthUsername)
	}
	if ctx.AuthPassword != "secret" {
		t.Fatalf("expected auth password %q, got %q", "secret", ctx.AuthPassword)
	}
}

func TestNewConnectContextWithFQDNAndUnparsableSourceAddress(t *testing.T) {
	request := &gosocks5.Request{
		Request: statute.Request{Command: statute.CommandBind},
		RemoteAddr: stubAddr{
			network: "tcp",
			address: "not-a-host-port",
		},
		DestAddr: &statute.AddrSpec{
			FQDN: "example.com",
			Port: 1080,
		},
		AuthContext: &gosocks5.AuthContext{
			Method: statute.MethodUserPassAuth,
			Payload: map[string]string{
				"username": "bob",
			},
		},
	}

	ctx := newConnectContext(request)

	if ctx.Protocol != hook.ProtocolSOCKS5 {
		t.Fatalf("expected protocol %q, got %q", hook.ProtocolSOCKS5, ctx.Protocol)
	}
	if ctx.Source.IsValid() || ctx.Source.Port() != 0 {
		t.Fatalf("expected zero source for unparsable source address, got %v", ctx.Source)
	}
	if ctx.DestinationFQDN != "example.com" {
		t.Fatalf("expected destination FQDN %q, got %q", "example.com", ctx.DestinationFQDN)
	}
	if ctx.Destination.Addr().IsValid() {
		t.Fatalf("expected invalid destination IP for FQDN request, got %v", ctx.Destination.Addr())
	}
	if ctx.Destination.Port() != 1080 {
		t.Fatalf("expected destination port %d, got %d", 1080, ctx.Destination.Port())
	}
	if ctx.Command != statute.CommandBind {
		t.Fatalf("expected command %d, got %d", statute.CommandBind, ctx.Command)
	}
	if ctx.AuthMethod != statute.MethodUserPassAuth {
		t.Fatalf("expected auth method %d, got %d", statute.MethodUserPassAuth, ctx.AuthMethod)
	}
	if ctx.AuthUsername != "bob" {
		t.Fatalf("expected auth username %q, got %q", "bob", ctx.AuthUsername)
	}
	if ctx.AuthPassword != "" {
		t.Fatalf("expected empty auth password when missing from payload, got %q", ctx.AuthPassword)
	}
}
