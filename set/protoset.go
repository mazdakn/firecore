package set

import (
	"fmt"
	"slices"

	"github.com/mazdakn/firecore/proto"
)

// ProtoSet is a set of Proto protocol values.
type ProtoSet struct {
	set[proto.Proto]
}

// NewProtoSet returns an empty ProtoSet.
func NewProtoSet() *ProtoSet {
	return &ProtoSet{*newSet[proto.Proto]()}
}

func toProto(op string, v any) (proto.Proto, error) {
	switch val := v.(type) {
	case proto.Proto:
		return val, nil
	case string:
		p, err := proto.Parse(val)
		if err != nil {
			return 0, fmt.Errorf("invalid protocol %q: %w", val, err)
		}
		return *p, nil
	default:
		return 0, fmt.Errorf("%s: unsupported type %T", op, v)
	}
}

// Add inserts a value into the set. v must be either a proto.Proto value or a
// string protocol name/number.
func (ps *ProtoSet) Add(v any) error {
	p, err := toProto("ProtoSet.Add", v)
	if err != nil {
		return err
	}
	ps.set.Add(p)
	return nil
}

// Delete removes a value from the set. v accepts the same types as Add: a
// proto.Proto value or a string protocol name/number.
func (ps *ProtoSet) Delete(v any) error {
	p, err := toProto("ProtoSet.Delete", v)
	if err != nil {
		return err
	}
	ps.set.Delete(p)
	return nil
}

// Match reports whether p is present in the set.
func (ps *ProtoSet) Match(p proto.Proto) bool {
	return ps.Exists(p)
}

// String returns a human-readable representation of the ProtoSet.
// A single-protocol set renders as its name or number (e.g. "tcp").
// A multi-protocol set renders as a sorted brace-enclosed list (e.g. "{tcp,udp}").
func (ps *ProtoSet) String() string {
	protos := ps.keys()
	slices.Sort(protos)
	return formatStringers(protos)
}
