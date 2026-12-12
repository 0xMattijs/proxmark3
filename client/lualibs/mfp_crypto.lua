--[[
    MIFARE Plus SL3 crypto helpers, card side.

    Mirrors the reader-side math in client/src/mifare/mifare4.c so a simulator
    script can run the AES first-authentication three-pass and derive the same
    session keys a reader derives.

    AES here is AES-128 CBC. First auth and the MACs use a zero IV; non-first
    auth uses the counter/TI-derived IVR and IVW, passed to cbc_enc/cbc_dec. The
    pm3 Lua `core.aes128_*` primitives take a hex key and hex text and return raw
    bytes, one 16-byte block per call, so CBC chaining over several blocks is done
    here by hand (first block xors the IV, the rest xor the previous ciphertext).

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

-- CBC over a raw string whose length is a multiple of 16. iv defaults to zero
-- (the mode first-auth and the MACs use); non-first auth passes IVR / IVW.
local function cbc_enc(keyhex, data, iv)
    local out, prev = {}, iv or string.rep('\0', 16)
    for i = 1, #data, 16 do
        prev = ecb_enc(keyhex, xor_raw(data:sub(i, i + 15), prev))
        out[#out + 1] = prev
    end
    return table.concat(out)
end
M.cbc_enc = cbc_enc

local function cbc_dec(keyhex, data, iv)
    local out, prev = {}, iv or string.rep('\0', 16)
    for i = 1, #data, 16 do
        local ct = data:sub(i, i + 15)
        out[#out + 1] = xor_raw(ecb_dec(keyhex, ct), prev)
        prev = ct
    end
    return table.concat(out)
end
M.cbc_dec = cbc_dec

-- left-shift a 16-byte raw string by one bit, GF(2^128) reduction (RFC 4493)
local function dbl(b)
    local out, carry = {}, 0
    for i = 16, 1, -1 do
        local v = b:byte(i) * 2 + carry
        carry = v >= 256 and 1 or 0
        out[i] = string.char(v % 256)
    end
    local res = table.concat(out)
    if b:byte(1) >= 0x80 then
        res = res:sub(1, 15) .. string.char(res:byte(16) ~ 0x87)
    end
    return res
end

-- AES-CMAC (RFC 4493), key hex, msg raw bytes -> raw 16-byte tag
local function cmac(keyhex, msg)
    local k1 = dbl(ecb_enc(keyhex, string.rep('\0', 16)))
    local k2 = dbl(k1)
    local padded, subkey
    if #msg > 0 and #msg % 16 == 0 then
        padded, subkey = msg, k1
    else
        padded = msg .. '\x80'
        while #padded % 16 ~= 0 do padded = padded .. '\0' end
        subkey = k2
    end
    local last = xor_raw(padded:sub(-16), subkey)
    return cbc_enc(keyhex, padded:sub(1, #padded - 16) .. last):sub(-16)
end
M.cmac = cmac

-- MIFARE Plus truncated MAC: the 8 odd-indexed bytes of the CMAC (aes_cmac8)
local function cmac8(keyhex, msg)
    local full = cmac(keyhex, msg)
    local t = {}
    for i = 1, 8 do
        t[i] = full:sub(i * 2, i * 2)
    end
    return table.concat(t)
end
M.cmac8 = cmac8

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
