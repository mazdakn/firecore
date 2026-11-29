package lua

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	"github.com/mazdakn/firecore/filter"
	gopherlua "github.com/yuin/gopher-lua"
)

type HookRunner struct {
	L                *gopherlua.LState
	mu               sync.Mutex
	hasOnConnect     bool
	hasOnPacketWrite bool
}

var _ hook.Hook = (*HookRunner)(nil)

func NewHookRunner(scriptFile string) (*HookRunner, error) {
	L := gopherlua.NewState()
	registerHelpers(L)

	if err := L.DoFile(scriptFile); err != nil {
		L.Close()
		return nil, err
	}

	_, hasOnConnect := L.GetGlobal("on_connect").(*gopherlua.LFunction)
	_, hasOnPacketWrite := L.GetGlobal("on_packet_write").(*gopherlua.LFunction)
	return &HookRunner{
		L:                L,
		hasOnConnect:     hasOnConnect,
		hasOnPacketWrite: hasOnPacketWrite,
	}, nil
}

func (r *HookRunner) HasOnConnect() bool {
	return r != nil && r.hasOnConnect
}

func (r *HookRunner) HasOnPacketWrite() bool {
	return r != nil && r.hasOnPacketWrite
}

func (r *HookRunner) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.L.Close()
}

func addrString(ap netip.AddrPort) string {
	if !ap.Addr().IsValid() {
		return ""
	}
	return ap.Addr().Unmap().String()
}

func (r *HookRunner) newConnectTable(connCtx hook.ConnectContext) *gopherlua.LTable {
	tbl := r.L.NewTable()
	r.L.SetField(tbl, "protocol", gopherlua.LString(connCtx.Protocol))
	r.L.SetField(tbl, "source_ip", gopherlua.LString(addrString(connCtx.Source)))
	r.L.SetField(tbl, "source_port", gopherlua.LNumber(connCtx.Source.Port()))
	r.L.SetField(tbl, "destination_fqdn", gopherlua.LString(connCtx.DestinationFQDN))
	r.L.SetField(tbl, "destination_ip", gopherlua.LString(addrString(connCtx.Destination)))
	r.L.SetField(tbl, "destination_port", gopherlua.LNumber(connCtx.Destination.Port()))
	r.L.SetField(tbl, "command", gopherlua.LNumber(connCtx.Command))
	r.L.SetField(tbl, "auth_method", gopherlua.LNumber(connCtx.AuthMethod))
	r.L.SetField(tbl, "auth_username", gopherlua.LString(connCtx.AuthUsername))
	r.L.SetField(tbl, "auth_password", gopherlua.LString(connCtx.AuthPassword))
	return tbl
}

func parseConnectAction(v gopherlua.LValue) filter.Action {
	if v == gopherlua.LNil {
		return filter.Undecided
	}
	switch strings.ToLower(v.String()) {
	case "drop":
		return filter.Drop
	case "allow", "accept":
		return filter.Accept
	default:
		return filter.Undecided
	}
}

// OnConnect invokes the Lua on_connect hook and translates its string verdict
// into a firecore filter.Action.
func (r *HookRunner) OnConnect(connCtx hook.ConnectContext) (filter.Action, error) {
	if !r.HasOnConnect() {
		return filter.Undecided, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tbl := r.newConnectTable(connCtx)

	r.L.Push(r.L.GetGlobal("on_connect"))
	r.L.Push(tbl)

	err := r.L.PCall(1, 1, nil)
	verdict := r.L.Get(-1)
	r.L.Pop(1)
	if err != nil {
		return filter.Undecided, err
	}
	return parseConnectAction(verdict), nil
}

// OnPacketWrite invokes the Lua on_packet_write hook and allows it to rewrite
// bytes, drop the packet, or redirect the destination address.
func (r *HookRunner) OnPacketWrite(connCtx hook.ConnectContext, dir hook.Direction, data []byte) (hook.PacketWriteResult, error) {
	res := hook.PacketWriteResult{
		Data:        data,
		Destination: connCtx.Destination,
	}
	if !r.HasOnPacketWrite() {
		return res, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	tbl := r.newConnectTable(connCtx)
	r.L.SetField(tbl, "direction", gopherlua.LString(dir))
	r.L.SetField(tbl, "data", gopherlua.LString(string(data)))
	r.L.SetField(tbl, "data_len", gopherlua.LNumber(len(data)))

	r.L.Push(r.L.GetGlobal("on_packet_write"))
	r.L.Push(tbl)

	err := r.L.PCall(1, 1, nil)
	result := r.L.Get(-1)
	r.L.Pop(1)
	if err != nil {
		return hook.PacketWriteResult{}, err
	}

	destIP := addrString(connCtx.Destination)
	destPort := int(connCtx.Destination.Port())

	if ipVal, ok := r.L.GetField(tbl, "destination_ip").(gopherlua.LString); ok {
		destIP = string(ipVal)
	}
	if portVal, ok := r.L.GetField(tbl, "destination_port").(gopherlua.LNumber); ok {
		destPort = int(portVal)
	}

	switch v := result.(type) {
	case *gopherlua.LNilType:
	case gopherlua.LBool:
		if !bool(v) {
			res.Action = filter.Drop
		}
	case gopherlua.LString:
		res.Data = []byte(string(v))
	case *gopherlua.LTable:
		if b, ok := r.L.GetField(v, "drop").(gopherlua.LBool); ok && bool(b) {
			res.Action = filter.Drop
		}
		if s, ok := r.L.GetField(v, "data").(gopherlua.LString); ok {
			res.Data = []byte(string(s))
		}
		if ip, ok := r.L.GetField(v, "destination_ip").(gopherlua.LString); ok {
			destIP = string(ip)
		}
		if port, ok := r.L.GetField(v, "destination_port").(gopherlua.LNumber); ok {
			destPort = int(port)
		}
	default:
		return hook.PacketWriteResult{}, fmt.Errorf("on_packet_write must return string, table, boolean, or nil, got %s", result.Type().String())
	}

	if destPort < 0 || destPort > 65535 {
		return hook.PacketWriteResult{}, fmt.Errorf("on_packet_write invalid destination_port: %d", destPort)
	}
	port := uint16(destPort)
	if destIP == "" {
		res.Destination = netip.AddrPortFrom(netip.Addr{}, port)
	} else if addr, err := netip.ParseAddr(destIP); err == nil {
		res.Destination = netip.AddrPortFrom(addr.Unmap(), port)
	} else {
		res.DestinationHost = destIP
		res.Destination = netip.AddrPortFrom(netip.Addr{}, port)
	}

	return res, nil
}
