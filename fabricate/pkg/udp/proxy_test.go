package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	luaHooks "github.com/mazdakn/firecore/fabricate/pkg/lua"
	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/proto"
)

func startUDPEchoServer(t *testing.T, prefix string) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			reply := append([]byte(prefix), buf[:n]...)
			_, _ = conn.WriteToUDPAddrPort(reply, addr)
		}
	}()

	return conn, conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func startUDPProxyWithHook(t *testing.T, remoteAddr string, h hook.Hook) netip.AddrPort {
	t.Helper()

	listener, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen proxy udp: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Serve(ctx, listener, remoteAddr, h, 2*time.Second)
	}()

	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		<-done
	})

	return listener.LocalAddr().(*net.UDPAddr).AddrPort()
}

func startUDPProxy(t *testing.T, remoteAddr string, script string) netip.AddrPort {
	t.Helper()

	var h hook.Hook
	if script != "" {
		dir := t.TempDir()
		scriptPath := filepath.Join(dir, "hooks.lua")
		if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
			t.Fatalf("write script: %v", err)
		}
		runner, err := luaHooks.NewHookRunner(scriptPath)
		if err != nil {
			t.Fatalf("new hook runner: %v", err)
		}
		t.Cleanup(runner.Close)
		h = runner
	}

	return startUDPProxyWithHook(t, remoteAddr, h)
}

func TestUDPProxyRewriteAndEcho(t *testing.T) {
	t.Parallel()

	_, echoAddr := startUDPEchoServer(t, "echo:")
	script := `
function on_connect(ctx)
	if ctx.protocol ~= "udp" then
		return "DROP"
	end
	return "ALLOW"
end

function on_packet_write(ctx)
	if ctx.direction == "client_to_remote" then
		return string.upper(ctx.data)
	end
	if ctx.direction == "remote_to_client" then
		return ctx.data .. "!"
	end
	return nil
end
`
	proxyAddr := startUDPProxy(t, echoAddr.String(), script)

	client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(proxyAddr))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("write to proxy: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read from proxy: %v", err)
	}

	if got := string(buf[:n]); got != "echo:HELLO!" {
		t.Fatalf("unexpected UDP reply: got %q, want %q", got, "echo:HELLO!")
	}
}

func TestUDPProxyOnConnectDrop(t *testing.T) {
	t.Parallel()

	_, echoAddr := startUDPEchoServer(t, "echo:")
	script := `
function on_connect(ctx)
	return "DROP"
end
`
	proxyAddr := startUDPProxy(t, echoAddr.String(), script)

	client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(proxyAddr))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if _, err := client.Write([]byte("blocked")); err != nil {
		t.Fatalf("write to proxy: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1024)
	if _, err := client.Read(buf); err == nil {
		t.Fatalf("expected timeout when session is dropped by on_connect")
	}
}

func TestUDPProxyDropAndRedirectPerDatagram(t *testing.T) {
	t.Parallel()

	_, primaryAddr := startUDPEchoServer(t, "primary:")
	_, altAddr := startUDPEchoServer(t, "alt:")

	script := `
function on_packet_write(ctx)
	if ctx.direction == "client_to_remote" then
		if ctx.data == "dropme" then
			return false
		end
		if ctx.data == "reroute" then
			return {
				data = "rerouted",
				destination_ip = "` + altAddr.Addr().Unmap().String() + `",
				destination_port = ` + strconv.Itoa(int(altAddr.Port())) + `,
			}
		end
	end
	return nil
end
`
	proxyAddr := startUDPProxy(t, primaryAddr.String(), script)

	client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(proxyAddr))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	// 1. Send dropped datagram, followed by normal datagram
	if _, err := client.Write([]byte("dropme")); err != nil {
		t.Fatalf("write dropme: %v", err)
	}
	if _, err := client.Write([]byte("normal")); err != nil {
		t.Fatalf("write normal: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read normal reply: %v", err)
	}
	if got := string(buf[:n]); got != "primary:normal" {
		t.Fatalf("unexpected reply: got %q, want %q", got, "primary:normal")
	}

	// 2. Send redirected datagram to alternate upstream server
	if _, err := client.Write([]byte("reroute")); err != nil {
		t.Fatalf("write reroute: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("read rerouted reply: %v", err)
	}
	if got := string(buf[:n]); got != "alt:rerouted" {
		t.Fatalf("unexpected redirected reply: got %q, want %q", got, "alt:rerouted")
	}
}

func startUDPProxyWithFile(t *testing.T, remoteAddr, scriptPath string) netip.AddrPort {
	t.Helper()

	runner, err := luaHooks.NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner from %s: %v", scriptPath, err)
	}
	t.Cleanup(runner.Close)

	return startUDPProxyWithHook(t, remoteAddr, runner)
}

func TestUDPProxyWireGuardHeaderObfuscation(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "wg_header_obfs.lua")

	const (
		h1 uint32 = 0x4a7f2c91
		h2 uint32 = 0x8b1e6d52
		h4 uint32 = 0x6e25f8b4
	)

	// Fake WireGuard server: verifies standard WG headers and replies with WG responses.
	wgServer, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen fake wg server: %v", err)
	}
	t.Cleanup(func() { _ = wgServer.Close() })
	wgServerAddr := wgServer.LocalAddr().(*net.UDPAddr).AddrPort()

	var serverSeenMu sync.Mutex
	var serverSeen [][]byte
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := wgServer.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			serverSeenMu.Lock()
			serverSeen = append(serverSeen, pkt)
			serverSeenMu.Unlock()

			if len(pkt) < 4 {
				continue
			}
			switch binary.LittleEndian.Uint32(pkt[:4]) {
			case 1: // Handshake Initiation -> reply with Handshake Response (92 bytes)
				resp := make([]byte, 92)
				binary.LittleEndian.PutUint32(resp[:4], 2)
				copy(resp[4:], []byte("wg-handshake-response"))
				_, _ = wgServer.WriteToUDPAddrPort(resp, addr)
			case 4: // Transport Data -> echo back as Transport Data
				_, _ = wgServer.WriteToUDPAddrPort(pkt, addr)
			}
		}
	}()

	// Start server-side fabricate proxy (de-obfuscates inbound, obfuscates replies).
	t.Setenv("WG_OBFS_MODE", "server")
	serverProxyAddr := startUDPProxyWithFile(t, wgServerAddr.String(), scriptPath)

	// Wire-tap relay sitting between client proxy and server proxy to verify on-wire headers.
	wireTap, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatalf("listen wire tap: %v", err)
	}
	t.Cleanup(func() { _ = wireTap.Close() })
	wireTapAddr := wireTap.LocalAddr().(*net.UDPAddr).AddrPort()

	wireUpstream, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(serverProxyAddr))
	if err != nil {
		t.Fatalf("dial server proxy from wire tap: %v", err)
	}
	t.Cleanup(func() { _ = wireUpstream.Close() })

	var wireMu sync.Mutex
	var wireOutbound, wireInbound [][]byte
	var lastClientAddr netip.AddrPort
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := wireTap.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			wireMu.Lock()
			lastClientAddr = addr
			wireOutbound = append(wireOutbound, pkt)
			wireMu.Unlock()
			_, _ = wireUpstream.Write(pkt)
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := wireUpstream.Read(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			wireMu.Lock()
			wireInbound = append(wireInbound, pkt)
			dst := lastClientAddr
			wireMu.Unlock()
			if dst.IsValid() {
				_, _ = wireTap.WriteToUDPAddrPort(pkt, dst)
			}
		}
	}()

	// Start client-side fabricate proxy pointing at the wire-tap relay.
	t.Setenv("WG_OBFS_MODE", "client")
	clientProxyAddr := startUDPProxyWithFile(t, wireTapAddr.String(), scriptPath)

	wgClient, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(clientProxyAddr))
	if err != nil {
		t.Fatalf("dial client proxy: %v", err)
	}
	t.Cleanup(func() { _ = wgClient.Close() })

	// 1. Send WireGuard Handshake Initiation (148 bytes, type=1).
	initPkt := make([]byte, 148)
	binary.LittleEndian.PutUint32(initPkt[:4], 1)
	copy(initPkt[4:], []byte("wg-handshake-init"))

	if _, err := wgClient.Write(initPkt); err != nil {
		t.Fatalf("write handshake init: %v", err)
	}

	_ = wgClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := wgClient.Read(buf)
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if n != 92 || binary.LittleEndian.Uint32(buf[:4]) != 2 {
		t.Fatalf("unexpected handshake response: len=%d header=0x%08x", n, binary.LittleEndian.Uint32(buf[:4]))
	}
	if !bytes.HasPrefix(buf[4:n], []byte("wg-handshake-response")) {
		t.Fatalf("unexpected handshake response body: %q", buf[4:25])
	}

	// 2. Send WireGuard Transport Data (48 bytes, type=4).
	dataPkt := make([]byte, 48)
	binary.LittleEndian.PutUint32(dataPkt[:4], 4)
	copy(dataPkt[4:], []byte("wg-encrypted-transport-payload"))

	if _, err := wgClient.Write(dataPkt); err != nil {
		t.Fatalf("write transport data: %v", err)
	}

	_ = wgClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = wgClient.Read(buf)
	if err != nil {
		t.Fatalf("read transport echo: %v", err)
	}
	if !bytes.Equal(buf[:n], dataPkt) {
		t.Fatalf("transport roundtrip mismatch: got %x, want %x", buf[:n], dataPkt)
	}

	// Verify packets captured on the wire used H1/H2/H4 rather than WireGuard 1/2/4.
	wireMu.Lock()
	defer wireMu.Unlock()
	if len(wireOutbound) != 2 || len(wireInbound) != 2 {
		t.Fatalf("expected 2 outbound and 2 inbound wire packets, got %d and %d", len(wireOutbound), len(wireInbound))
	}
	if got := binary.LittleEndian.Uint32(wireOutbound[0][:4]); got != h1 {
		t.Fatalf("wire handshake init header: got 0x%08x, want 0x%08x", got, h1)
	}
	if got := binary.LittleEndian.Uint32(wireInbound[0][:4]); got != h2 {
		t.Fatalf("wire handshake resp header: got 0x%08x, want 0x%08x", got, h2)
	}
	if got := binary.LittleEndian.Uint32(wireOutbound[1][:4]); got != h4 {
		t.Fatalf("wire transport out header: got 0x%08x, want 0x%08x", got, h4)
	}
	if got := binary.LittleEndian.Uint32(wireInbound[1][:4]); got != h4 {
		t.Fatalf("wire transport in header: got 0x%08x, want 0x%08x", got, h4)
	}

	// Verify the fake WG server saw exact original packets.
	serverSeenMu.Lock()
	defer serverSeenMu.Unlock()
	if len(serverSeen) != 2 || !bytes.Equal(serverSeen[0], initPkt) || !bytes.Equal(serverSeen[1], dataPkt) {
		t.Fatalf("fake WG server did not receive expected unobfuscated packets (count=%d)", len(serverSeen))
	}
}

func TestUDPProxyWithFilterEngine(t *testing.T) {
	t.Parallel()

	_, echoAddr := startUDPEchoServer(t, "echo:")

	engine := filter.New()
	dropBlocked, err := filter.NewRule(
		filter.WithProto(proto.UDP),
		filter.WithPayload("^blocked"),
		filter.WithAction(filter.Drop),
	)
	if err != nil {
		t.Fatalf("new rule: %v", err)
	}
	if err := engine.AddRule(dropBlocked); err != nil {
		t.Fatalf("add rule: %v", err)
	}

	proxyAddr := startUDPProxyWithHook(t, echoAddr.String(), hook.NewFilterHook(engine))

	client, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(proxyAddr))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	if _, err := client.Write([]byte("blocked-msg")); err != nil {
		t.Fatalf("write blocked: %v", err)
	}
	if _, err := client.Write([]byte("allowed-msg")); err != nil {
		t.Fatalf("write allowed: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read allowed reply: %v", err)
	}
	if got := string(buf[:n]); got != "echo:allowed-msg" {
		t.Fatalf("unexpected reply: got %q, want %q", got, "echo:allowed-msg")
	}
	if dropBlocked.PacketCount() != 1 {
		t.Fatalf("expected drop rule packet count 1, got %d", dropBlocked.PacketCount())
	}
}
