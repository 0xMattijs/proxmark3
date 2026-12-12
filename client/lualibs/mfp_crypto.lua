--[[
    MIFARE Plus SL3 crypto helpers, card side.

    Mirrors the reader-side math in client/src/mifare/mifare4.c so a simulator
    script can run the AES first-authentication three-pass and derive the same
    session keys a reader derives.

    AES here is AES-128 with a zero IV, the mode MIFARE Plus uses. The pm3 Lua
    `core.aes128_*` primitives take a hex key and hex text and return raw bytes,
    one 16-byte block per call, so CBC chaining over several blocks is done here
    by hand (block 1 of a zero-IV CBC run equals ECB, the rest xor the previous
    ciphertext).

    local mfp = require('mfp_crypto')
    local kenc, kmac = mfp.session_keys(rnda, rndb, keyhex)
--]]

local M = {}

-- raw bytes -> lowercase hex
local function tohex(raw)
    return (raw:gsub('.', function(c) return string.format('%02x', c:byte()) end))
end
M.tohex = tohex

-- hex string -> raw bytes
local function unhex(h)
    return (h:gsub('%x%x', function(b) return string.char(tonumber(b, 16)) end))
end
M.unhex = unhex

-- xor two equal-length raw strings
local function xor_raw(a, b)
    local out = {}
    for i = 1, #a do
        out[i] = string.char(a:byte(i) ~ b:byte(i))
    end
    return table.concat(out)
end
M.xor_raw = xor_raw

-- rotate a raw string left by one byte
local function rotl1(s)
    return s:sub(2) .. s:sub(1, 1)
end
M.rotl1 = rotl1

-- single-block primitives: raw 16 in -> raw 16 out
local function ecb_enc(keyhex, blk)
    return core.aes128_encrypt_ecb(keyhex, tohex(blk))
end

local function ecb_dec(keyhex, blk)
    return core.aes128_decrypt_ecb(keyhex, tohex(blk))
end

-- zero-IV CBC over a raw string whose length is a multiple of 16
local function cbc_enc(keyhex, data)
    local out, prev = {}, string.rep('\0', 16)
    for i = 1, #data, 16 do
        prev = ecb_enc(keyhex, xor_raw(data:sub(i, i + 15), prev))
        out[#out + 1] = prev
    end
    return table.concat(out)
end
M.cbc_enc = cbc_enc

local function cbc_dec(keyhex, data)
    local out, prev = {}, string.rep('\0', 16)
    for i = 1, #data, 16 do
        local ct = data:sub(i, i + 15)
        out[#out + 1] = xor_raw(ecb_dec(keyhex, ct), prev)
        prev = ct
    end
    return table.concat(out)
end
M.cbc_dec = cbc_dec

-- session keys, identical derivation to MifareAuth4(). rnda/rndb raw 16 bytes.
-- returns kenc, kmac as raw 16-byte strings.
local function session_keys(rnda, rndb, keyhex)
    local kenc = rnda:sub(12, 16) .. rndb:sub(12, 16)
                 .. xor_raw(rnda:sub(5, 9), rndb:sub(5, 9)) .. '\x11'
    local kmac = rnda:sub(8, 12) .. rndb:sub(8, 12)
                 .. xor_raw(rnda:sub(1, 5), rndb:sub(1, 5)) .. '\x22'
    return ecb_enc(keyhex, kenc), ecb_enc(keyhex, kmac)
end
M.session_keys = session_keys

return M
