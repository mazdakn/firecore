package firecore

import (
	"cmp"
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
	"slices"
)

// v4Range is an inclusive IPv4 address interval [lo, hi].
type v4Range struct {
	lo uint32
	hi uint32
}

// u128 is an unsigned 128-bit integer used for exact IPv6 interval arithmetic.
type u128 struct {
	hi uint64
	lo uint64
}

var u128Max = u128{hi: math.MaxUint64, lo: math.MaxUint64}

// v6Range is an inclusive IPv6 address interval [lo, hi].
type v6Range struct {
	lo u128
	hi u128
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func u32ToAddr(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}

func addrToU128(a netip.Addr) u128 {
	b := a.As16()
	return u128{
		hi: binary.BigEndian.Uint64(b[:8]),
		lo: binary.BigEndian.Uint64(b[8:]),
	}
}

func u128ToAddr(v u128) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v.hi)
	binary.BigEndian.PutUint64(b[8:], v.lo)
	return netip.AddrFrom16(b)
}

func cmpU128(a, b u128) int {
	if a.hi != b.hi {
		return cmp.Compare(a.hi, b.hi)
	}
	return cmp.Compare(a.lo, b.lo)
}

func incU128(a u128) u128 {
	lo, carry := bits.Add64(a.lo, 1, 0)
	return u128{hi: a.hi + carry, lo: lo}
}

func decU128(a u128) u128 {
	lo, borrow := bits.Sub64(a.lo, 1, 0)
	return u128{hi: a.hi - borrow, lo: lo}
}

func subU128(a, b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return u128{hi: hi, lo: lo}
}

func trailingZerosU128(v u128) int {
	if v.lo != 0 {
		return bits.TrailingZeros64(v.lo)
	}
	return 64 + bits.TrailingZeros64(v.hi)
}

func bitLenU128(v u128) int {
	if v.hi != 0 {
		return 64 + bits.Len64(v.hi)
	}
	return bits.Len64(v.lo)
}

func maskU128(n int) u128 {
	switch {
	case n <= 0:
		return u128{}
	case n >= 128:
		return u128Max
	case n == 64:
		return u128{lo: math.MaxUint64}
	case n < 64:
		return u128{lo: (uint64(1) << n) - 1}
	default:
		return u128{hi: (uint64(1) << (n - 64)) - 1, lo: math.MaxUint64}
	}
}

func prefixToV4Range(p netip.Prefix) v4Range {
	lo := addrToU32(p.Addr())
	hostBits := 32 - p.Bits()
	if hostBits == 32 {
		return v4Range{lo: 0, hi: math.MaxUint32}
	}
	if hostBits == 0 {
		return v4Range{lo: lo, hi: lo}
	}
	return v4Range{lo: lo, hi: lo | ((uint32(1) << hostBits) - 1)}
}

func prefixToV6Range(p netip.Prefix) v6Range {
	lo := addrToU128(p.Addr())
	hostBits := 128 - p.Bits()
	if hostBits == 128 {
		return v6Range{lo: u128{}, hi: u128Max}
	}
	if hostBits == 0 {
		return v6Range{lo: lo, hi: lo}
	}
	m := maskU128(hostBits)
	return v6Range{
		lo: lo,
		hi: u128{hi: lo.hi | m.hi, lo: lo.lo | m.lo},
	}
}

func mergeV4Ranges(in []v4Range) []v4Range {
	if len(in) == 0 {
		return nil
	}
	sorted := slices.Clone(in)
	slices.SortFunc(sorted, func(a, b v4Range) int {
		if a.lo != b.lo {
			return cmp.Compare(a.lo, b.lo)
		}
		return cmp.Compare(a.hi, b.hi)
	})
	out := sorted[:1]
	for _, r := range sorted[1:] {
		last := &out[len(out)-1]
		if last.hi == math.MaxUint32 || r.lo <= last.hi+1 {
			if r.hi > last.hi {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func mergeV6Ranges(in []v6Range) []v6Range {
	if len(in) == 0 {
		return nil
	}
	sorted := slices.Clone(in)
	slices.SortFunc(sorted, func(a, b v6Range) int {
		if c := cmpU128(a.lo, b.lo); c != 0 {
			return c
		}
		return cmpU128(a.hi, b.hi)
	})
	out := sorted[:1]
	for _, r := range sorted[1:] {
		last := &out[len(out)-1]
		if last.hi == u128Max || cmpU128(r.lo, incU128(last.hi)) <= 0 {
			if cmpU128(r.hi, last.hi) > 0 {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func matchV4Ranges(rs []v4Range, v uint32) bool {
	lo, hi := 0, len(rs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if rs[mid].hi < v {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(rs) && v >= rs[lo].lo
}

func matchV6Ranges(rs []v6Range, v u128) bool {
	lo, hi := 0, len(rs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cmpU128(rs[mid].hi, v) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(rs) && cmpU128(v, rs[lo].lo) >= 0
}

func diffV4Ranges(a, b []v4Range) []v4Range {
	if len(a) == 0 || len(b) == 0 {
		return slices.Clone(a)
	}
	var out []v4Range
	j := 0
	for _, r := range a {
		curLo := r.lo
		consumed := false
		for j < len(b) && b[j].hi < curLo {
			j++
		}
		for k := j; k < len(b) && b[k].lo <= r.hi; k++ {
			if b[k].lo > curLo {
				out = append(out, v4Range{lo: curLo, hi: b[k].lo - 1})
			}
			if b[k].hi >= r.hi {
				consumed = true
				break
			}
			curLo = b[k].hi + 1
		}
		if !consumed {
			out = append(out, v4Range{lo: curLo, hi: r.hi})
		}
	}
	return out
}

func diffV6Ranges(a, b []v6Range) []v6Range {
	if len(a) == 0 || len(b) == 0 {
		return slices.Clone(a)
	}
	var out []v6Range
	j := 0
	for _, r := range a {
		curLo := r.lo
		consumed := false
		for j < len(b) && cmpU128(b[j].hi, curLo) < 0 {
			j++
		}
		for k := j; k < len(b) && cmpU128(b[k].lo, r.hi) <= 0; k++ {
			if cmpU128(b[k].lo, curLo) > 0 {
				out = append(out, v6Range{lo: curLo, hi: decU128(b[k].lo)})
			}
			if cmpU128(b[k].hi, r.hi) >= 0 {
				consumed = true
				break
			}
			curLo = incU128(b[k].hi)
		}
		if !consumed {
			out = append(out, v6Range{lo: curLo, hi: r.hi})
		}
	}
	return out
}

func intersectV4Ranges(a, b []v4Range) []v4Range {
	var out []v4Range
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo := max(a[i].lo, b[j].lo)
		hi := min(a[i].hi, b[j].hi)
		if lo <= hi {
			out = append(out, v4Range{lo: lo, hi: hi})
		}
		if a[i].hi < b[j].hi {
			i++
		} else {
			j++
		}
	}
	return out
}

func intersectV6Ranges(a, b []v6Range) []v6Range {
	var out []v6Range
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo := a[i].lo
		if cmpU128(b[j].lo, lo) > 0 {
			lo = b[j].lo
		}
		hi := a[i].hi
		if cmpU128(b[j].hi, hi) < 0 {
			hi = b[j].hi
		}
		if cmpU128(lo, hi) <= 0 {
			out = append(out, v6Range{lo: lo, hi: hi})
		}
		if cmpU128(a[i].hi, b[j].hi) < 0 {
			i++
		} else {
			j++
		}
	}
	return out
}

func overlapsV4Ranges(a, b []v4Range) bool {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		if a[i].lo <= b[j].hi && b[j].lo <= a[i].hi {
			return true
		}
		if a[i].hi < b[j].hi {
			i++
		} else {
			j++
		}
	}
	return false
}

func overlapsV6Ranges(a, b []v6Range) bool {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		if cmpU128(a[i].lo, b[j].hi) <= 0 && cmpU128(b[j].lo, a[i].hi) <= 0 {
			return true
		}
		if cmpU128(a[i].hi, b[j].hi) < 0 {
			i++
		} else {
			j++
		}
	}
	return false
}

func subsetV4Ranges(sub, sup []v4Range) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sup) == 0 {
		return false
	}
	j := 0
	for _, r := range sub {
		for j < len(sup) && sup[j].hi < r.lo {
			j++
		}
		if j >= len(sup) || sup[j].lo > r.lo || sup[j].hi < r.hi {
			return false
		}
	}
	return true
}

func subsetV6Ranges(sub, sup []v6Range) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sup) == 0 {
		return false
	}
	j := 0
	for _, r := range sub {
		for j < len(sup) && cmpU128(sup[j].hi, r.lo) < 0 {
			j++
		}
		if j >= len(sup) || cmpU128(sup[j].lo, r.lo) > 0 || cmpU128(sup[j].hi, r.hi) < 0 {
			return false
		}
	}
	return true
}

func v4RangeToPrefixes(r v4Range, out []netip.Prefix) []netip.Prefix {
	if r.lo == 0 && r.hi == math.MaxUint32 {
		return append(out, netip.PrefixFrom(u32ToAddr(0), 0))
	}
	lo := r.lo
	for {
		tz := bits.TrailingZeros32(lo)
		span := r.hi - lo
		maxBits := 0
		if span > 0 {
			bl := bits.Len32(span)
			if span == (uint32(1)<<bl)-1 {
				maxBits = bl
			} else {
				maxBits = bl - 1
			}
		}
		sizeBits := min(tz, maxBits)
		out = append(out, netip.PrefixFrom(u32ToAddr(lo), 32-sizeBits))
		end := lo | ((uint32(1) << sizeBits) - 1)
		if end >= r.hi || end == math.MaxUint32 {
			break
		}
		lo = end + 1
	}
	return out
}

func v6RangeToPrefixes(r v6Range, out []netip.Prefix) []netip.Prefix {
	if r.lo == (u128{}) && r.hi == u128Max {
		return append(out, netip.PrefixFrom(u128ToAddr(u128{}), 0))
	}
	lo := r.lo
	for {
		tz := trailingZerosU128(lo)
		span := subU128(r.hi, lo)
		maxBits := 0
		if span != (u128{}) {
			bl := bitLenU128(span)
			if span == maskU128(bl) {
				maxBits = bl
			} else {
				maxBits = bl - 1
			}
		}
		sizeBits := min(tz, maxBits)
		out = append(out, netip.PrefixFrom(u128ToAddr(lo), 128-sizeBits))
		m := maskU128(sizeBits)
		end := u128{hi: lo.hi | m.hi, lo: lo.lo | m.lo}
		if cmpU128(end, r.hi) >= 0 || end == u128Max {
			break
		}
		lo = incU128(end)
	}
	return out
}

// --- PortRange interval algebra ---

func mergePortRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}
	sorted := slices.Clone(in)
	slices.SortFunc(sorted, func(a, b PortRange) int {
		if a.Start != b.Start {
			return cmp.Compare(a.Start, b.Start)
		}
		return cmp.Compare(a.End, b.End)
	})
	out := sorted[:1]
	for _, r := range sorted[1:] {
		last := &out[len(out)-1]
		if uint32(r.Start) <= uint32(last.End)+1 {
			if r.End > last.End {
				last.End = r.End
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func matchPortRanges(rs []PortRange, port uint16) bool {
	lo, hi := 0, len(rs)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if rs[mid].End < port {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(rs) && port >= rs[lo].Start
}

func intersectPortRanges(a, b []PortRange) []PortRange {
	var out []PortRange
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo := max(a[i].Start, b[j].Start)
		hi := min(a[i].End, b[j].End)
		if lo <= hi {
			out = append(out, PortRange{Start: lo, End: hi})
		}
		if a[i].End < b[j].End {
			i++
		} else {
			j++
		}
	}
	return out
}

func diffPortRanges(a, b []PortRange) []PortRange {
	if len(a) == 0 || len(b) == 0 {
		return slices.Clone(a)
	}
	var out []PortRange
	j := 0
	for _, r := range a {
		curStart := r.Start
		consumed := false
		for j < len(b) && b[j].End < curStart {
			j++
		}
		for k := j; k < len(b) && b[k].Start <= r.End; k++ {
			if b[k].Start > curStart {
				out = append(out, PortRange{Start: curStart, End: b[k].Start - 1})
			}
			if b[k].End >= r.End {
				consumed = true
				break
			}
			curStart = b[k].End + 1
		}
		if !consumed {
			out = append(out, PortRange{Start: curStart, End: r.End})
		}
	}
	return out
}

func overlapsPortRanges(a, b []PortRange) bool {
	for i, j := 0, 0; i < len(a) && j < len(b); {
		if a[i].Start <= b[j].End && b[j].Start <= a[i].End {
			return true
		}
		if a[i].End < b[j].End {
			i++
		} else {
			j++
		}
	}
	return false
}

func subsetPortRanges(sub, sup []PortRange) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sup) == 0 {
		return false
	}
	j := 0
	for _, r := range sub {
		for j < len(sup) && sup[j].End < r.Start {
			j++
		}
		if j >= len(sup) || sup[j].Start > r.Start || sup[j].End < r.End {
			return false
		}
	}
	return true
}
