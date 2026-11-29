package lua

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/mazdakn/firecore/fabricate/pkg/hook"
	"github.com/mazdakn/firecore/filter"
)

func TestOnPacketWrite(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "hooks.lua")
	script := `
function on_connect(ctx)
	return "ALLOW"
end

function on_packet_write(ctx)
	if ctx.direction == "client_to_remote" then
		return string.upper(ctx.data)
	end
	return nil
end
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	runner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner: %v", err)
	}
	defer runner.Close()

	if !runner.HasOnConnect() {
		t.Fatalf("expected on_connect hook to be detected")
	}
	if !runner.HasOnPacketWrite() {
		t.Fatalf("expected on_packet_write hook to be detected")
	}

	verdict, err := runner.OnConnect(hook.ConnectContext{})
	if err != nil {
		t.Fatalf("call on_connect: %v", err)
	}
	if verdict != filter.Accept {
		t.Fatalf("unexpected verdict: %v", verdict)
	}

	rewritten, err := runner.OnPacketWrite(hook.ConnectContext{Protocol: hook.ProtocolSOCKS5}, hook.ClientToRemote, []byte("hello"))
	if err != nil {
		t.Fatalf("call on_packet_write rewrite: %v", err)
	}
	if string(rewritten.Data) != "HELLO" {
		t.Fatalf("unexpected rewritten payload: %q", string(rewritten.Data))
	}
	if rewritten.Action == filter.Drop {
		t.Fatalf("did not expect packet to be dropped")
	}

	unchanged, err := runner.OnPacketWrite(hook.ConnectContext{Protocol: hook.ProtocolSOCKS5}, hook.RemoteToClient, []byte("hello"))
	if err != nil {
		t.Fatalf("call on_packet_write passthrough: %v", err)
	}
	if string(unchanged.Data) != "hello" {
		t.Fatalf("unexpected passthrough payload: %q", string(unchanged.Data))
	}
}

func TestOnPacketWriteDropAndRedirect(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "hooks.lua")
	script := `
function on_packet_write(ctx)
	if ctx.data == "drop-bool" then
		return false
	end
	if ctx.data == "drop-table" then
		return { drop = true }
	end
	if ctx.data == "redirect-table" then
		return {
			data = "redirected",
			destination_ip = "10.0.0.99",
			destination_port = 5353,
		}
	end
	if ctx.data == "redirect-ctx" then
		ctx.destination_ip = "10.0.0.42"
		ctx.destination_port = 9000
		return "mutated"
	end
	return nil
end
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	runner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner: %v", err)
	}
	defer runner.Close()

	baseCtx := hook.ConnectContext{
		Protocol:    hook.ProtocolUDP,
		Destination: netip.MustParseAddrPort("127.0.0.1:8080"),
	}

	res, err := runner.OnPacketWrite(baseCtx, hook.ClientToRemote, []byte("drop-bool"))
	if err != nil {
		t.Fatalf("drop-bool: %v", err)
	}
	if res.Action != filter.Drop {
		t.Fatalf("expected drop-bool to set Action=Drop, got %v", res.Action)
	}

	res, err = runner.OnPacketWrite(baseCtx, hook.ClientToRemote, []byte("drop-table"))
	if err != nil {
		t.Fatalf("drop-table: %v", err)
	}
	if res.Action != filter.Drop {
		t.Fatalf("expected drop-table to set Action=Drop, got %v", res.Action)
	}

	res, err = runner.OnPacketWrite(baseCtx, hook.ClientToRemote, []byte("redirect-table"))
	if err != nil {
		t.Fatalf("redirect-table: %v", err)
	}
	if res.Action == filter.Drop || string(res.Data) != "redirected" || res.Destination != netip.MustParseAddrPort("10.0.0.99:5353") {
		t.Fatalf("unexpected redirect-table result: %+v", res)
	}

	res, err = runner.OnPacketWrite(baseCtx, hook.ClientToRemote, []byte("redirect-ctx"))
	if err != nil {
		t.Fatalf("redirect-ctx: %v", err)
	}
	if res.Action == filter.Drop || string(res.Data) != "mutated" || res.Destination != netip.MustParseAddrPort("10.0.0.42:9000") {
		t.Fatalf("unexpected redirect-ctx result: %+v", res)
	}
}

func TestOnPacketWriteRejectsInvalidReturnType(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "hooks.lua")
	script := `
function on_packet_write(ctx)
	return 123
end
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	runner, err := NewHookRunner(scriptPath)
	if err != nil {
		t.Fatalf("new hook runner: %v", err)
	}
	defer runner.Close()

	if _, err := runner.OnPacketWrite(hook.ConnectContext{}, hook.ClientToRemote, []byte("hello")); err == nil {
		t.Fatalf("expected invalid return type error")
	}
}
