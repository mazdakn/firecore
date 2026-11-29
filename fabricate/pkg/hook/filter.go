package hook

import (
	"github.com/mazdakn/firecore/filter"
)

// FilterHook adapts a firecore filter.Engine to the proxy Hook interface so
// firewall rules can filter connections and packet payloads directly.
type FilterHook struct {
	engine *filter.Engine
}

var _ Hook = (*FilterHook)(nil)

// NewFilterHook returns a Hook backed by engine. If engine is nil, the
// returned hook is a no-op.
func NewFilterHook(engine *filter.Engine) *FilterHook {
	return &FilterHook{engine: engine}
}

func (f *FilterHook) HasOnConnect() bool {
	return f != nil && f.engine != nil
}

func (f *FilterHook) HasOnPacketWrite() bool {
	return f != nil && f.engine != nil
}

func (f *FilterHook) OnConnect(ctx ConnectContext) (filter.Action, error) {
	if !f.HasOnConnect() {
		return filter.Undecided, nil
	}
	res, err := f.engine.Evaluate(ctx.Packet(ClientToRemote, nil))
	if err != nil {
		return filter.Undecided, err
	}
	return res.Verdict, nil
}

func (f *FilterHook) OnPacketWrite(ctx ConnectContext, dir Direction, data []byte) (PacketWriteResult, error) {
	out := PacketWriteResult{
		Data:        data,
		Destination: ctx.Destination,
	}
	if !f.HasOnPacketWrite() {
		return out, nil
	}
	res, err := f.engine.Evaluate(ctx.Packet(dir, data))
	if err != nil {
		return PacketWriteResult{}, err
	}
	out.Action = res.Verdict
	return out, nil
}
