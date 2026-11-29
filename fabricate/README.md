# Fabricate

Run with defaults (no Lua script):

```bash
./bin/fabricate
```

Use a custom Lua script file:

```bash
./bin/fabricate -script rules.lua
```

Run with the standalone UDP proxy enabled:

```bash
./bin/fabricate -udp-local 127.0.0.1:9998 -udp-remote 127.0.0.1:5353 -script rules.lua
```

Available Lua hooks (`ctx.protocol` is `"socks5"` or `"udp"`):

- `on_connect(ctx)` runs before a SOCKS5 `CONNECT` request or new UDP session is allowed through. Return `"DROP"` to reject the connection/session.
- `on_packet_write(ctx)` runs for proxied TCP/UDP payload writes (`ctx.direction` is `"client_to_remote"` or `"remote_to_client"`):
  - Return `nil` to keep the original bytes and destination.
  - Return a `string` to replace the payload bytes.
  - Return `false` to drop the packet/datagram.
  - Return a `table` (`{ data = "...", drop = false, destination_ip = "10.0.0.1", destination_port = 5353 }`) or mutate `ctx.destination_ip` / `ctx.destination_port` to rewrite, drop, or redirect individual UDP datagrams.

Built-in Lua helper modules (available globally and via `require`):

- `bytes`: `pack_u16_le`, `pack_u16_be`, `pack_u32_le`, `pack_u32_be`, `unpack_u16_le`, `unpack_u16_be`, `unpack_u32_le`, `unpack_u32_be`, `patch`, `xor`, `hex_encode`, `hex_decode`, `random`
- `bit`: 32-bit unsigned `band`, `bor`, `bxor`, `bnot`, `lshift`, `rshift`

### WireGuard Header Obfuscation (H1–H4 Remapping)

[scripts/wg_header_obfs.lua](scripts/wg_header_obfs.lua) remaps the 4-byte WireGuard message type headers (`1`–`4`) to custom uint32 values (`WG_H1`–`WG_H4`, decimal or `0x...` hex):

```bash
# Client side (point WireGuard peer Endpoint to 127.0.0.1:51820)
WG_OBFS_MODE=client ./bin/fabricate -local "" -udp-local 127.0.0.1:51820 -udp-remote <server-ip>:51821 -script fabricate/scripts/wg_header_obfs.lua

# Server side (forwards de-obfuscated traffic to local WireGuard on 127.0.0.1:51820)
WG_OBFS_MODE=server ./bin/fabricate -local "" -udp-local 0.0.0.0:51821 -udp-remote 127.0.0.1:51820 -script fabricate/scripts/wg_header_obfs.lua
```
