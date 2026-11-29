package hook

import (
	"net/netip"

	"github.com/mazdakn/firecore/filter"
	"github.com/mazdakn/firecore/packet"
	"github.com/mazdakn/firecore/proto"
)

// Direction identifies the traffic direction of a proxied packet write.
type Direction string

const (
	ClientToRemote Direction = "client_to_remote"
	RemoteToClient Direction = "remote_to_client"
)

// Protocol identifies the proxy protocol handling a connection or session.
type Protocol string

const (
	ProtocolSOCKS5 Protocol = "socks5"
	ProtocolUDP    Protocol = "udp"
)

// Proto maps the proxy protocol to its underlying firecore IP protocol.
func (p Protocol) Proto() proto.Proto {
	switch p {
	case ProtocolSOCKS5:
		return proto.TCP
	case ProtocolUDP:
		return proto.UDP
	default:
		return 0
	}
}

// ConnectContext holds metadata for an incoming proxy connection or session.
type ConnectContext struct {
	// Protocol is the proxy protocol (e.g. ProtocolSOCKS5, ProtocolUDP).
	Protocol Protocol
	// Source is the client address and port.
	Source netip.AddrPort
	// Destination is the target address and port. For SOCKS5 domain requests
	// without a resolved IP, Destination.Addr() is invalid while
	// Destination.Port() holds the requested port.
	Destination netip.AddrPort
	// DestinationFQDN is the domain name requested by the client, if any.
	DestinationFQDN string
	// Command is the SOCKS5 command byte (1=connect, 2=bind, 3=associate), or 0 for raw UDP.
	Command uint8
	// AuthMethod is the negotiated SOCKS5 auth method byte.
	AuthMethod uint8
	// AuthUsername is the authenticated username, when username/password auth is used.
	AuthUsername string
	// AuthPassword is the authenticated password, when username/password auth is used.
	AuthPassword string
}

// Packet converts the connection context into a firecore Packet oriented in
// dir so it can be evaluated directly by a filter.Engine.
func (c ConnectContext) Packet(dir Direction, payload []byte) *packet.Packet {
	src, dst := c.Source, c.Destination
	if dir == RemoteToClient {
		src, dst = dst, src
	}
	return &packet.Packet{
		Src:     src,
		Dst:     dst,
		Proto:   c.Protocol.Proto(),
		Payload: payload,
		Size:    uint32(len(payload)),
	}
}

// PacketWriteResult holds the outcome of an OnPacketWrite hook invocation.
type PacketWriteResult struct {
	// Data is the payload bytes to forward (possibly rewritten).
	Data []byte
	// Action is the hook verdict; filter.Drop discards the packet/datagram.
	Action filter.Action
	// Destination is the target IP:port to forward to.
	Destination netip.AddrPort
	// DestinationHost holds a hostname redirect when the hook supplied a non-IP
	// host. When set, Destination.Port() holds the target port.
	DestinationHost string
}

// Hook intercepts proxy connections and packet writes.
// Implementations must be safe for concurrent use.
type Hook interface {
	HasOnConnect() bool
	HasOnPacketWrite() bool
	OnConnect(ctx ConnectContext) (filter.Action, error)
	OnPacketWrite(ctx ConnectContext, dir Direction, data []byte) (PacketWriteResult, error)
}

// Chain composes multiple hooks so they execute sequentially.
// OnConnect stops on the first error or filter.Drop verdict.
// OnPacketWrite pipes rewritten payload and destination overrides from each
// hook to the next, stopping on the first error or filter.Drop verdict.
func Chain(hooks ...Hook) Hook {
	var active []Hook
	for _, h := range hooks {
		if h != nil {
			active = append(active, h)
		}
	}
	if len(active) == 0 {
		return nil
	}
	if len(active) == 1 {
		return active[0]
	}
	return chainHook(active)
}

type chainHook []Hook

func (c chainHook) HasOnConnect() bool {
	for _, h := range c {
		if h.HasOnConnect() {
			return true
		}
	}
	return false
}

func (c chainHook) HasOnPacketWrite() bool {
	for _, h := range c {
		if h.HasOnPacketWrite() {
			return true
		}
	}
	return false
}

func (c chainHook) OnConnect(ctx ConnectContext) (filter.Action, error) {
	verdict := filter.Undecided
	for _, h := range c {
		if !h.HasOnConnect() {
			continue
		}
		v, err := h.OnConnect(ctx)
		if err != nil {
			return filter.Undecided, err
		}
		if v == filter.Drop {
			return filter.Drop, nil
		}
		if v != filter.Undecided {
			verdict = v
		}
	}
	return verdict, nil
}

func (c chainHook) OnPacketWrite(ctx ConnectContext, dir Direction, data []byte) (PacketWriteResult, error) {
	res := PacketWriteResult{
		Data:        data,
		Destination: ctx.Destination,
	}
	currentCtx := ctx
	for _, h := range c {
		if !h.HasOnPacketWrite() {
			continue
		}
		next, err := h.OnPacketWrite(currentCtx, dir, res.Data)
		if err != nil {
			return PacketWriteResult{}, err
		}
		if next.Action == filter.Drop {
			return next, nil
		}
		res.Data = next.Data
		if next.Action != filter.Undecided {
			res.Action = next.Action
		}
		if next.DestinationHost != "" {
			res.DestinationHost = next.DestinationHost
			res.Destination = next.Destination
			currentCtx.Destination = next.Destination
		} else if next.Destination.IsValid() && next.Destination != currentCtx.Destination {
			res.DestinationHost = ""
			res.Destination = next.Destination
			currentCtx.Destination = next.Destination
		}
	}
	return res, nil
}
