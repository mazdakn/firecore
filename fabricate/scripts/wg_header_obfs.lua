-- WireGuard header obfuscation (Technique 1: AmneziaWG H1-H4 style magic-byte remapping).
--
-- Remaps the 4-byte little-endian WireGuard message type header:
--   1 (Handshake Initiation) <-> H1
--   2 (Handshake Response)   <-> H2
--   3 (Cookie Reply)         <-> H3
--   4 (Transport Data)       <-> H4
--
-- Configuration via environment variables (must match on both client and server):
--   WG_OBFS_MODE = "client" | "server" (default: "client")
--   WG_H1, WG_H2, WG_H3, WG_H4 = custom uint32 values (decimal or 0x... hex)
--
-- Example:
--   Client: WG_OBFS_MODE=client ./bin/fabricate -local "" -udp-local 127.0.0.1:51820 -udp-remote <server>:51821 -script fabricate/scripts/wg_header_obfs.lua
--   Server: WG_OBFS_MODE=server ./bin/fabricate -local "" -udp-local 0.0.0.0:51821 -udp-remote 127.0.0.1:51820 -script fabricate/scripts/wg_header_obfs.lua

local MODE = os.getenv("WG_OBFS_MODE") or "client"
assert(MODE == "client" or MODE == "server", "WG_OBFS_MODE must be 'client' or 'server', got: " .. tostring(MODE))

local function parse_header_id(env_name, default_val)
    local raw = os.getenv(env_name)
    if not raw or raw == "" then
        return default_val
    end
    local n = tonumber(raw)
    assert(n ~= nil, env_name .. " must be a valid uint32 (decimal or 0x hex), got: " .. tostring(raw))
    return n
end

local HEADERS = {
    [1] = parse_header_id("WG_H1", 0x4a7f2c91),
    [2] = parse_header_id("WG_H2", 0x8b1e6d52),
    [3] = parse_header_id("WG_H3", 0xc390a417),
    [4] = parse_header_id("WG_H4", 0x6e25f8b4),
}

local WG_TO_OBFS = {}
local OBFS_TO_WG = {}

do
    local seen = {}
    for wg_type = 1, 4 do
        local h = HEADERS[wg_type]
        local packed_obfs = bytes.pack_u32_le(h) -- validates uint32 range
        assert(h < 1 or h > 4, string.format("WG_H%d must not collide with standard WireGuard types 1-4", wg_type))
        assert(not seen[h], string.format("WG_H1-WG_H4 values must be unique (duplicate: %u)", h))
        seen[h] = true

        WG_TO_OBFS[wg_type] = packed_obfs
        OBFS_TO_WG[h] = bytes.pack_u32_le(wg_type)
    end
end

local function remap_header(data, header_map)
    local hdr = bytes.unpack_u32_le(data, 1)
    if not hdr then
        return false
    end
    local replacement = header_map[hdr]
    if not replacement then
        return false
    end
    return bytes.patch(data, 1, replacement)
end

function on_packet_write(ctx)
    if ctx.protocol ~= "udp" then
        return nil
    end

    local should_obfuscate = (MODE == "client" and ctx.direction == "client_to_remote")
        or (MODE == "server" and ctx.direction == "remote_to_client")

    if should_obfuscate then
        return remap_header(ctx.data, WG_TO_OBFS)
    end
    return remap_header(ctx.data, OBFS_TO_WG)
end
