package lua

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	"github.com/mazdakn/firecore/filter"
)

func runHelperScript(t *testing.T, script string) *HookRunner {
	t.Helper()
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "helpers.lua")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	runner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner: %v", err)
	}
	t.Cleanup(runner.Close)
	return runner
}

func TestBytesHelpers(t *testing.T) {
	t.Parallel()

	script := `
local b = require("bytes")
assert(b == bytes, "require('bytes') should match global bytes")

assert(bytes.pack_u16_le(0x1234) == string.char(0x34, 0x12))
assert(bytes.pack_u16_be(0x1234) == string.char(0x12, 0x34))
assert(bytes.pack_u32_le(0xdeadbeef) == string.char(0xef, 0xbe, 0xad, 0xde))
assert(bytes.pack_u32_be(0xdeadbeef) == string.char(0xde, 0xad, 0xbe, 0xef))

assert(bytes.unpack_u16_le(string.char(0x34, 0x12)) == 0x1234)
assert(bytes.unpack_u16_be(string.char(0x12, 0x34)) == 0x1234)
assert(bytes.unpack_u32_le(string.char(0xef, 0xbe, 0xad, 0xde)) == 0xdeadbeef)
assert(bytes.unpack_u32_be(string.char(0xde, 0xad, 0xbe, 0xef)) == 0xdeadbeef)

assert(bytes.unpack_u16_le("xx" .. string.char(0x01, 0x02), 3) == 0x0201)
assert(bytes.unpack_u32_le("x" .. string.char(0x04, 0x00, 0x00, 0x00) .. "y", 2) == 4)
assert(bytes.unpack_u32_le("abc") == nil)
assert(bytes.unpack_u16_be("a", 1) == nil)
assert(bytes.unpack_u32_be("abcd", 0) == nil)

assert(bytes.patch(string.char(0x01, 0x00, 0x00, 0x00) .. "hello", 1, string.char(0xaa, 0xbb, 0xcc, 0xdd)) == string.char(0xaa, 0xbb, 0xcc, 0xdd) .. "hello")
assert(bytes.patch("abcdef", 3, "XY") == "abXYef")

local key = string.char(0xaa, 0x55)
local masked = bytes.xor("hello world", key)
assert(masked ~= "hello world")
assert(bytes.xor(masked, key) == "hello world")

local ff = string.char(0xff)
local partial = bytes.xor("abcdef", ff, 2, 3)
assert(string.sub(partial, 1, 1) == "a")
assert(string.sub(partial, 5, 6) == "ef")
assert(bytes.xor(partial, ff, 2, 3) == "abcdef")

assert(bytes.hex_encode(string.char(0x00, 0x0a, 0xff)) == "000aff")
local dec, err = bytes.hex_decode("000aff")
assert(err == nil and dec == string.char(0x00, 0x0a, 0xff))
local bad, badErr = bytes.hex_decode("zz")
assert(bad == nil and type(badErr) == "string")

local r0 = bytes.random(0)
assert(#r0 == 0)
local r16 = bytes.random(16)
assert(#r16 == 16)

function on_packet_write(ctx)
	return bytes.patch(ctx.data, 1, bytes.pack_u32_le(0x11223344))
end
`
	runner := runHelperScript(t, script)

	res, err := runner.OnPacketWrite(hook.ConnectContext{Protocol: hook.ProtocolUDP}, hook.ClientToRemote, []byte{1, 0, 0, 0, 'o', 'k'})
	if err != nil {
		t.Fatalf("call on_packet_write: %v", err)
	}
	want := []byte{0x44, 0x33, 0x22, 0x11, 'o', 'k'}
	if !bytes.Equal(res.Data, want) {
		t.Fatalf("unexpected patched payload: got %x, want %x", res.Data, want)
	}
}

func TestBytesHelpersArgumentErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		expr string
	}{
		{"u16_negative", `bytes.pack_u16_le(-1)`},
		{"u16_overflow", `bytes.pack_u16_be(65536)`},
		{"u16_float", `bytes.pack_u16_le(1.5)`},
		{"u32_negative", `bytes.pack_u32_le(-1)`},
		{"u32_overflow", `bytes.pack_u32_be(4294967296)`},
		{"patch_oob", `bytes.patch("abc", 2, "xyz")`},
		{"patch_zero_offset", `bytes.patch("abc", 0, "x")`},
		{"xor_empty_key", `bytes.xor("abc", "")`},
		{"xor_oob_offset", `bytes.xor("abc", "k", 5)`},
		{"xor_oob_len", `bytes.xor("abc", "k", 2, 5)`},
		{"random_negative", `bytes.random(-1)`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			scriptPath := filepath.Join(dir, "err.lua")
			if err := os.WriteFile(scriptPath, []byte(tc.expr), 0o600); err != nil {
				t.Fatalf("write script: %v", err)
			}
			runner, err := NewHookRunner(scriptPath)
			if err == nil {
				runner.Close()
				t.Fatalf("expected error for %s", tc.expr)
			}
		})
	}
}

func TestBitHelpers(t *testing.T) {
	t.Parallel()

	script := `
local b = require("bit")
assert(b == bit, "require('bit') should match global bit")

assert(bit.band(0xff00ff00, 0x0f0f0f0f) == 0x0f000f00)
assert(bit.band(0xff, 0x0f, 0x03) == 0x03)
assert(bit.bor(0xf0, 0x0f, 0x100) == 0x1ff)
assert(bit.bxor(0xdeadbeef, 0xffffffff) == 0x21524110)
assert(bit.bnot(0) == 0xffffffff)
assert(bit.bnot(0xdeadbeef) == 0x21524110)
assert(bit.lshift(1, 31) == 0x80000000)
assert(bit.lshift(1, 32) == 0)
assert(bit.rshift(0x80000000, 31) == 1)
assert(bit.rshift(0xffffffff, 32) == 0)
`
	runHelperScript(t, script)
}

func TestWGHeaderObfsScript(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "wg_header_obfs.lua")

	t.Setenv("WG_H1", "0x11111111")
	t.Setenv("WG_H2", "0x22222222")
	t.Setenv("WG_H3", "0x33333333")
	t.Setenv("WG_H4", "0x44444444")

	t.Setenv("WG_OBFS_MODE", "client")
	clientRunner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("load client script: %v", err)
	}
	defer clientRunner.Close()

	t.Setenv("WG_OBFS_MODE", "server")
	serverRunner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("load server script: %v", err)
	}
	defer serverRunner.Close()

	expectedHeaders := map[uint32]uint32{
		1: 0x11111111,
		2: 0x22222222,
		3: 0x33333333,
		4: 0x44444444,
	}

	udpCtx := hook.ConnectContext{Protocol: hook.ProtocolUDP}
	for wgType, wantObfs := range expectedHeaders {
		orig := make([]byte, 16)
		binary.LittleEndian.PutUint32(orig[:4], wgType)
		copy(orig[4:], []byte("payload-data"))

		obfsRes, err := clientRunner.OnPacketWrite(udpCtx, hook.ClientToRemote, orig)
		if err != nil {
			t.Fatalf("client obfuscate type %d: %v", wgType, err)
		}
		if obfsRes.Action == filter.Drop {
			t.Fatalf("client unexpectedly dropped type %d", wgType)
		}
		if got := binary.LittleEndian.Uint32(obfsRes.Data[:4]); got != wantObfs {
			t.Fatalf("type %d: got header 0x%08x, want 0x%08x", wgType, got, wantObfs)
		}
		if !bytes.Equal(obfsRes.Data[4:], orig[4:]) {
			t.Fatalf("type %d: body mutated during obfuscation", wgType)
		}

		deobfsRes, err := serverRunner.OnPacketWrite(udpCtx, hook.ClientToRemote, obfsRes.Data)
		if err != nil {
			t.Fatalf("server deobfuscate type %d: %v", wgType, err)
		}
		if deobfsRes.Action == filter.Drop || !bytes.Equal(deobfsRes.Data, orig) {
			t.Fatalf("type %d: server roundtrip mismatch: action=%v got=%x want=%x", wgType, deobfsRes.Action, deobfsRes.Data, orig)
		}

		// Reverse path: server -> client
		serverOut, err := serverRunner.OnPacketWrite(udpCtx, hook.RemoteToClient, orig)
		if err != nil {
			t.Fatalf("server obfuscate reply type %d: %v", wgType, err)
		}
		if serverOut.Action == filter.Drop || binary.LittleEndian.Uint32(serverOut.Data[:4]) != wantObfs {
			t.Fatalf("server reply type %d unexpected: action=%v data=%x", wgType, serverOut.Action, serverOut.Data)
		}

		clientIn, err := clientRunner.OnPacketWrite(udpCtx, hook.RemoteToClient, serverOut.Data)
		if err != nil {
			t.Fatalf("client deobfuscate reply type %d: %v", wgType, err)
		}
		if clientIn.Action == filter.Drop || !bytes.Equal(clientIn.Data, orig) {
			t.Fatalf("reply type %d roundtrip mismatch: action=%v got=%x want=%x", wgType, clientIn.Action, clientIn.Data, orig)
		}
	}

	// Non-matching and short UDP packets should be dropped.
	for _, bad := range [][]byte{{1, 2, 3}, {9, 0, 0, 0, 'x'}} {
		res, err := serverRunner.OnPacketWrite(udpCtx, hook.ClientToRemote, bad)
		if err != nil {
			t.Fatalf("server bad packet %x: %v", bad, err)
		}
		if res.Action != filter.Drop {
			t.Fatalf("expected server to drop unrecognized packet %x", bad)
		}
	}

	// Non-UDP (SOCKS5) traffic passes through unchanged.
	socksRes, err := clientRunner.OnPacketWrite(hook.ConnectContext{Protocol: hook.ProtocolSOCKS5}, hook.ClientToRemote, []byte("GET / HTTP/1.1"))
	if err != nil {
		t.Fatalf("socks5 passthrough: %v", err)
	}
	if socksRes.Action == filter.Drop || string(socksRes.Data) != "GET / HTTP/1.1" {
		t.Fatalf("expected socks5 passthrough, got %+v", socksRes)
	}
}

func TestWGHeaderObfsScriptRejectsInvalidConfig(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "wg_header_obfs.lua")

	t.Run("duplicate_headers", func(t *testing.T) {
		t.Setenv("WG_H1", "0x12345678")
		t.Setenv("WG_H2", "0x12345678")
		runner, err := NewHookRunner(scriptPath)
		if err == nil {
			runner.Close()
			t.Fatalf("expected error for duplicate WG_H1/WG_H2")
		}
	})

	t.Run("collides_with_standard_wg_type", func(t *testing.T) {
		t.Setenv("WG_H1", "1")
		runner, err := NewHookRunner(scriptPath)
		if err == nil {
			runner.Close()
			t.Fatalf("expected error when WG_H1 collides with standard WireGuard type 1")
		}
	})

	t.Run("invalid_mode", func(t *testing.T) {
		t.Setenv("WG_OBFS_MODE", "invalid")
		runner, err := NewHookRunner(scriptPath)
		if err == nil {
			runner.Close()
			t.Fatalf("expected error for invalid WG_OBFS_MODE")
		}
	})
}
