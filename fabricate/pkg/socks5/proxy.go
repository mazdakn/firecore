package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	"github.com/mazdakn/firecore/filter"
	gosocks5 "github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/statute"
)

const proxyBufferSize = 32 * 1024

func newConnectContext(request *gosocks5.Request) hook.ConnectContext {
	connCtx := hook.ConnectContext{
		Protocol:        hook.ProtocolSOCKS5,
		DestinationFQDN: request.DestAddr.FQDN,
		Command:         request.Command,
	}
	var destAddr netip.Addr
	if addr, ok := netip.AddrFromSlice(request.DestAddr.IP); ok {
		destAddr = addr.Unmap()
	}
	var destPort uint16
	if request.DestAddr.Port > 0 && request.DestAddr.Port <= 65535 {
		destPort = uint16(request.DestAddr.Port)
	}
	connCtx.Destination = netip.AddrPortFrom(destAddr, destPort)

	if addrPort, err := netip.ParseAddrPort(request.RemoteAddr.String()); err == nil {
		connCtx.Source = netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
	}
	if request.AuthContext != nil {
		connCtx.AuthMethod = request.AuthContext.Method
		if username, ok := request.AuthContext.Payload["username"]; ok {
			connCtx.AuthUsername = username
		}
		if password, ok := request.AuthContext.Payload["password"]; ok {
			connCtx.AuthPassword = password
		}
	}
	return connCtx
}

type closeWriter interface {
	CloseWrite() error
}

func writeAll(dst io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := dst.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func proxyWithPacketHook(dst io.Writer, src io.Reader, h hook.Hook, connCtx hook.ConnectContext, dir hook.Direction) error {
	if tcpConn, ok := dst.(closeWriter); ok {
		defer tcpConn.CloseWrite() //nolint: errcheck
	}

	buf := make([]byte, proxyBufferSize)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			payload := buf[:n]
			if h != nil && h.HasOnPacketWrite() {
				res, err := h.OnPacketWrite(connCtx, dir, payload)
				if err != nil {
					return err
				}
				if res.Action == filter.Drop {
					continue
				}
				payload = res.Data
			}
			if err := writeAll(dst, payload); err != nil {
				return err
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func handleConnectWithPacketHook(ctx context.Context, writer io.Writer, request *gosocks5.Request, h hook.Hook) error {
	dialer := &net.Dialer{}
	target, err := dialer.DialContext(ctx, "tcp", request.DestAddr.String())
	if err != nil {
		msg := err.Error()
		resp := statute.RepHostUnreachable
		if strings.Contains(msg, "refused") {
			resp = statute.RepConnectionRefused
		} else if strings.Contains(msg, "network is unreachable") {
			resp = statute.RepNetworkUnreachable
		}
		if err := gosocks5.SendReply(writer, resp, nil); err != nil {
			return fmt.Errorf("failed to send reply, %v", err)
		}
		return fmt.Errorf("connect to %v failed, %v", request.RawDestAddr, err)
	}
	defer target.Close() //nolint: errcheck

	if err := gosocks5.SendReply(writer, statute.RepSuccess, target.LocalAddr()); err != nil {
		return fmt.Errorf("failed to send reply, %v", err)
	}

	connCtx := newConnectContext(request)
	errCh := make(chan error, 2)
	go func() { errCh <- proxyWithPacketHook(target, request.Reader, h, connCtx, hook.ClientToRemote) }()
	go func() { errCh <- proxyWithPacketHook(writer, target, h, connCtx, hook.RemoteToClient) }()

	for range 2 {
		if err := <-errCh; err != nil {
			return err
		}
	}
	return nil
}

func Run(_ context.Context, address string, h hook.Hook) {
	connectMiddleware := func(_ context.Context, _ io.Writer, request *gosocks5.Request) error {
		if h == nil {
			return nil
		}
		connCtx := newConnectContext(request)
		verdict, err := h.OnConnect(connCtx)
		if err != nil {
			slog.Error("Failed to run on_connect hook", "err", err)
			return err
		}

		slog.Info("Verdict", "verdict", verdict)
		if verdict == filter.Drop {
			return fmt.Errorf("forbidden request")
		}
		return nil
	}

	var opts []gosocks5.Option
	if h != nil && h.HasOnConnect() {
		slog.Info("Enabled on_connect hook for SOCKS5 proxy")
		opts = append(opts, gosocks5.WithConnectMiddleware(connectMiddleware))
	}
	if h != nil && h.HasOnPacketWrite() {
		slog.Info("Enabled on_packet_write hook for SOCKS5 proxy")
		opts = append(opts, gosocks5.WithConnectHandle(func(ctx context.Context, writer io.Writer, request *gosocks5.Request) error {
			return handleConnectWithPacketHook(ctx, writer, request, h)
		}))
	}

	server := gosocks5.NewServer(opts...)

	slog.Info("Fabricate SOCKS5 server listening", "address", address)
	if err := server.ListenAndServe("tcp", address); err != nil {
		slog.Error("Server failed", "err", err)
		os.Exit(1)
	}
}
