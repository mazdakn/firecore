package lua

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math"

	gopherlua "github.com/yuin/gopher-lua"
)

func registerHelpers(L *gopherlua.LState) {
	registerModule(L, "bytes", bytesModuleFuncs)
	registerModule(L, "bit", bitModuleFuncs)
}

func registerModule(L *gopherlua.LState, name string, funcs map[string]gopherlua.LGFunction) {
	mod := L.SetFuncs(L.NewTable(), funcs)
	L.SetGlobal(name, mod)
	L.PreloadModule(name, func(L *gopherlua.LState) int {
		L.Push(mod)
		return 1
	})
}

var bytesModuleFuncs = map[string]gopherlua.LGFunction{
	"pack_u16_le":   luaPackU16LE,
	"pack_u16_be":   luaPackU16BE,
	"pack_u32_le":   luaPackU32LE,
	"pack_u32_be":   luaPackU32BE,
	"unpack_u16_le": luaUnpackU16LE,
	"unpack_u16_be": luaUnpackU16BE,
	"unpack_u32_le": luaUnpackU32LE,
	"unpack_u32_be": luaUnpackU32BE,
	"patch":         luaBytesPatch,
	"xor":           luaBytesXOR,
	"hex_encode":    luaHexEncode,
	"hex_decode":    luaHexDecode,
	"random":        luaBytesRandom,
}

var bitModuleFuncs = map[string]gopherlua.LGFunction{
	"band":   luaBitAnd,
	"bor":    luaBitOr,
	"bxor":   luaBitXor,
	"bnot":   luaBitNot,
	"lshift": luaBitLShift,
	"rshift": luaBitRShift,
}

func checkUintRange(L *gopherlua.LState, idx int, max uint64, label string) uint64 {
	v := float64(L.CheckNumber(idx))
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < 0 || v > float64(max) {
		L.ArgError(idx, "expected integer in range "+label)
	}
	return uint64(v)
}

func checkBitUint32(L *gopherlua.LState, idx int) uint32 {
	v := float64(L.CheckNumber(idx))
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
		L.ArgError(idx, "expected integer")
	}
	return uint32(int64(v))
}

func luaPackU16LE(L *gopherlua.LState) int {
	v := uint16(checkUintRange(L, 1, math.MaxUint16, "[0, 65535]"))
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], v)
	L.Push(gopherlua.LString(buf[:]))
	return 1
}

func luaPackU16BE(L *gopherlua.LState) int {
	v := uint16(checkUintRange(L, 1, math.MaxUint16, "[0, 65535]"))
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	L.Push(gopherlua.LString(buf[:]))
	return 1
}

func luaPackU32LE(L *gopherlua.LState) int {
	v := uint32(checkUintRange(L, 1, math.MaxUint32, "[0, 4294967295]"))
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], v)
	L.Push(gopherlua.LString(buf[:]))
	return 1
}

func luaPackU32BE(L *gopherlua.LState) int {
	v := uint32(checkUintRange(L, 1, math.MaxUint32, "[0, 4294967295]"))
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	L.Push(gopherlua.LString(buf[:]))
	return 1
}

func unpackSlice(L *gopherlua.LState, size int) ([]byte, bool) {
	data := L.CheckString(1)
	offset := L.OptInt(2, 1)
	if offset < 1 || offset-1+size > len(data) {
		return nil, false
	}
	start := offset - 1
	return []byte(data[start : start+size]), true
}

func luaUnpackU16LE(L *gopherlua.LState) int {
	b, ok := unpackSlice(L, 2)
	if !ok {
		L.Push(gopherlua.LNil)
		return 1
	}
	L.Push(gopherlua.LNumber(binary.LittleEndian.Uint16(b)))
	return 1
}

func luaUnpackU16BE(L *gopherlua.LState) int {
	b, ok := unpackSlice(L, 2)
	if !ok {
		L.Push(gopherlua.LNil)
		return 1
	}
	L.Push(gopherlua.LNumber(binary.BigEndian.Uint16(b)))
	return 1
}

func luaUnpackU32LE(L *gopherlua.LState) int {
	b, ok := unpackSlice(L, 4)
	if !ok {
		L.Push(gopherlua.LNil)
		return 1
	}
	L.Push(gopherlua.LNumber(binary.LittleEndian.Uint32(b)))
	return 1
}

func luaUnpackU32BE(L *gopherlua.LState) int {
	b, ok := unpackSlice(L, 4)
	if !ok {
		L.Push(gopherlua.LNil)
		return 1
	}
	L.Push(gopherlua.LNumber(binary.BigEndian.Uint32(b)))
	return 1
}

func luaBytesPatch(L *gopherlua.LState) int {
	data := L.CheckString(1)
	offset := L.CheckInt(2)
	replacement := L.CheckString(3)

	if offset < 1 || offset-1+len(replacement) > len(data) {
		L.ArgError(2, "patch range out of bounds")
	}

	out := []byte(data)
	copy(out[offset-1:], replacement)
	L.Push(gopherlua.LString(out))
	return 1
}

func luaBytesXOR(L *gopherlua.LState) int {
	data := L.CheckString(1)
	key := L.CheckString(2)
	if len(key) == 0 {
		L.ArgError(2, "key must not be empty")
	}

	offset := L.OptInt(3, 1)
	if offset < 1 || offset > len(data)+1 {
		L.ArgError(3, "offset out of bounds")
	}
	start := offset - 1
	remaining := len(data) - start

	length := L.OptInt(4, remaining)
	if length < 0 || length > remaining {
		L.ArgError(4, "length out of bounds")
	}

	out := []byte(data)
	for i := 0; i < length; i++ {
		out[start+i] ^= key[i%len(key)]
	}
	L.Push(gopherlua.LString(out))
	return 1
}

func luaHexEncode(L *gopherlua.LState) int {
	data := L.CheckString(1)
	L.Push(gopherlua.LString(hex.EncodeToString([]byte(data))))
	return 1
}

func luaHexDecode(L *gopherlua.LState) int {
	encoded := L.CheckString(1)
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		L.Push(gopherlua.LNil)
		L.Push(gopherlua.LString(err.Error()))
		return 2
	}
	L.Push(gopherlua.LString(decoded))
	return 1
}

func luaBytesRandom(L *gopherlua.LState) int {
	n := L.CheckInt(1)
	if n < 0 {
		L.ArgError(1, "length must be non-negative")
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := rand.Read(buf); err != nil {
			L.RaiseError("random generation failed: %v", err)
		}
	}
	L.Push(gopherlua.LString(buf))
	return 1
}

func luaBitAnd(L *gopherlua.LState) int {
	n := L.GetTop()
	if n < 2 {
		L.ArgError(2, "expected at least 2 arguments")
	}
	res := checkBitUint32(L, 1)
	for i := 2; i <= n; i++ {
		res &= checkBitUint32(L, i)
	}
	L.Push(gopherlua.LNumber(res))
	return 1
}

func luaBitOr(L *gopherlua.LState) int {
	n := L.GetTop()
	if n < 2 {
		L.ArgError(2, "expected at least 2 arguments")
	}
	res := checkBitUint32(L, 1)
	for i := 2; i <= n; i++ {
		res |= checkBitUint32(L, i)
	}
	L.Push(gopherlua.LNumber(res))
	return 1
}

func luaBitXor(L *gopherlua.LState) int {
	n := L.GetTop()
	if n < 2 {
		L.ArgError(2, "expected at least 2 arguments")
	}
	res := checkBitUint32(L, 1)
	for i := 2; i <= n; i++ {
		res ^= checkBitUint32(L, i)
	}
	L.Push(gopherlua.LNumber(res))
	return 1
}

func luaBitNot(L *gopherlua.LState) int {
	v := checkBitUint32(L, 1)
	L.Push(gopherlua.LNumber(^v))
	return 1
}

func luaBitLShift(L *gopherlua.LState) int {
	v := checkBitUint32(L, 1)
	shift := L.CheckInt(2)
	if shift < 0 {
		L.ArgError(2, "shift count must be non-negative")
	}
	if shift >= 32 {
		L.Push(gopherlua.LNumber(0))
		return 1
	}
	L.Push(gopherlua.LNumber(v << uint(shift)))
	return 1
}

func luaBitRShift(L *gopherlua.LState) int {
	v := checkBitUint32(L, 1)
	shift := L.CheckInt(2)
	if shift < 0 {
		L.ArgError(2, "shift count must be non-negative")
	}
	if shift >= 32 {
		L.Push(gopherlua.LNumber(0))
		return 1
	}
	L.Push(gopherlua.LNumber(v >> uint(shift)))
	return 1
}
