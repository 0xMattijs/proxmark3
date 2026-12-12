local getopt = require('getopt')
local ansicolors = require('ansicolors')
local utils = require('utils')
local sim = require('sim14a_apdu')
local sl3 = require('mfp_sl3')
local mfp = require('mfp_crypto')

copyright = ''
author = 'Claude'
version = 'v1.0.0'
desc = [[
Simulates a MIFARE Plus card at security level 3 (SL3), host-driven.
The device forwards each ISO/IEC 14443-4 command, this script answers it.

Scope: AES authentication - first (AuthFirst 0x70/0x73, AuthContinue 0x72) and
non-first re-key (AuthNonFirst 0x76) - then the read family (0x30-0x37) and
single-block write family (0xA0-0xA3), data in the clear, command and/or
response CMAC'd. A reader that authenticates with the configured key can read
and write blocks with verifying MACs; writes are read back from a write-through
overlay. A reader with the wrong key is rejected. The "encrypted" opcodes are
answered the same as the plain ones: the reader (mifare4.c) sends block data in
the clear and does not decipher responses, so no block data is actually
enciphered. One key is configured, so non-first auth re-keys that same key.
Blocks read back as filler (byte = block number); -f loads a dump instead.

To help a reader classify the card before auth, it also answers GetVersion
(0x60/0xAF, reporting Plus EV1) and presents a MIFARE Plus-shaped ATS. Both are
modeled, not captured from a card.

The card model lives in the mfp_sl3 library, the crypto in mfp_crypto, the
receive loop in sim14a_apdu. The crypto mirrors client/src/mifare/mifare4.c.
Press <Enter> or the pm3 button to stop.
]]
example = [[
    -- default key (all zero), accept any key number, default UID
    script run hf_mfp_sim

    -- AES key and the key number the reader must request for an SL3 sector
    script run hf_mfp_sim -k 000102030405060708090a0b0c0d0e0f -n 4000 -u 11223344
]]
usage = [[
script run hf_mfp_sim [-h] [-k <hex>] [-n <hex>] [-u <hex>] [-f <file>] [-v] [-t]
]]
arguments = [[
    -h             this help
    -k <hex>       16 byte AES key (default all zero)
    -n <hex>       2 byte key number the reader must request, e.g. 4000 (default: accept any)
    -u <hex>       4, 7 or 10 byte UID (default 11223344)
    -f <file>      binary dump to serve as block data (16 bytes per block; default: filler)
    -v             verbose, print each auth step
    -t             offline self-test of the crypto and the auth state machine, then exit
]]

local function help()
    print(copyright)
    print(author)
    print(version)
    print(desc)
    print(ansicolors.cyan..'Usage'..ansicolors.reset)
    print(usage)
    print(ansicolors.cyan..'Arguments'..ansicolors.reset)
    print(arguments)
    print(ansicolors.cyan..'Example usage'..ansicolors.reset)
    print(example)
end

-- offline self-test: pins the crypto to known vectors, runs a full first-auth
-- against the card model (correct and wrong key), then a MAC'd read round trip
-- with the reader verifying the card's response MAC. Prints one result line.
local function selftest()
    local key = '000102030405060708090a0b0c0d0e0f'
    local rnda = mfp.unhex('000102030405060708090a0b0c0d0e0f')
    local rndb = mfp.unhex('101112131415161718191a1b1c1d1e1f')
    local kenc, kmac = mfp.session_keys(rnda, rndb, key)
    local kmac1 = mfp.tohex(kmac)  -- hex form, as cmac8 expects
    local ok = mfp.tohex(mfp.cbc_enc(key, rndb)) == '07feef74e1d5036e900eee118e949293'
             and mfp.tohex(kenc) == 'c4a061ad1ed49c60e41f1ed9709d9f8d'
             and kmac1 == '1ecb47fbecc6bf77d6b0fb7e8dafaded'
    -- RFC 4493 CMAC known-answer vectors (standard test key)
    local rfck = '2b7e151628aed2a6abf7158809cf4f3c'
    ok = ok and mfp.tohex(mfp.cmac(rfck, '')) == 'bb1d6929e95937287fa37d129b756746'
       and mfp.tohex(mfp.cmac(rfck, mfp.unhex('6bc1bee22e409f96e93d7e117393172a')))
           == '070a16b46b4d4144f79bdd9dd04a287c'

    -- le16 helper, reader side
    local function le16(n) return string.char(n & 0xff, (n >> 8) & 0xff) end

    -- MFP read/write MAC inputs pinned to a pycryptodome reference (mifare4.c
    -- CalculateMAC), so a shared field-layout bug in the round trip below cannot
    -- hide. Kmac/TI are the known vectors above, block 4, 16 bytes of data.
    local vti = mfp.unhex('0a0b0c0d')
    local vdata = mfp.unhex('00112233445566778899aabbccddeeff')
    ok = ok
       and mfp.tohex(mfp.cmac8(kmac1, '\x33' .. le16(0) .. vti .. '\x04\x00\x01')) == '50bbe5a061f9c41e'
       and mfp.tohex(mfp.cmac8(kmac1, '\x90' .. le16(1) .. vti .. '\x04\x00\x01' .. vdata)) == '383697e3eae4ee16'
       and mfp.tohex(mfp.cmac8(kmac1, '\xa3' .. le16(0) .. vti .. '\x04\x00' .. vdata)) == '8b5babe58a56c7a5'
       and mfp.tohex(mfp.cmac8(kmac1, '\x90' .. le16(1) .. vti)) == 'daef67ef32f8543d'
       -- the reader's default ("encrypted") opcodes 0x31 / 0xA1: same MAC layout,
       -- different opcode byte in the command MAC input
       and mfp.tohex(mfp.cmac8(kmac1, '\x31' .. le16(0) .. vti .. '\x04\x00\x01')) == '6e6704d56038db9c'
       and mfp.tohex(mfp.cmac8(kmac1, '\xa1' .. le16(0) .. vti .. '\x04\x00' .. vdata)) == '3f019889998a2d85'

    -- reader mirror of MifareAuth4; returns the session on success, nil otherwise
    local function auth(readerkey, card)
        local RndA = mfp.unhex('504d3320525247203230323600000000')
        local r1 = mfp.unhex(card('70004000'))
        if r1:byte(1) ~= 0x90 then return nil end
        local RndB = mfp.cbc_dec(readerkey, r1:sub(2, 17))
        local r2 = mfp.unhex(card('72' .. mfp.tohex(mfp.cbc_enc(readerkey, RndA .. mfp.rotl1(RndB)))))
        if r2:byte(1) ~= 0x90 then return nil end
        local dec = mfp.cbc_dec(readerkey, r2:sub(2, 33))
        if dec:sub(5, 20) ~= mfp.rotl1(RndA) then return nil end
        local ke, km = mfp.session_keys(RndA, RndB, readerkey)
        return { ti = dec:sub(1, 4), kmac = mfp.tohex(km), rctr = 0, wctr = 0 }
    end

    -- reader-side MAC'd read of one block (opcode 0x33 plain or 0x31 default);
    -- returns data or nil. The opcode byte goes into the command MAC input.
    local function read1(card, s, op, block_num)
        local b = string.char(block_num, 0, 1)
        local cmd = string.format('%02x', op) .. mfp.tohex(b)
                    .. mfp.tohex(mfp.cmac8(s.kmac, string.char(op) .. le16(s.rctr) .. s.ti .. b))
        local r = mfp.unhex(card(cmd))
        s.rctr = s.rctr + 1
        local data, resp_mac = r:sub(2, 17), r:sub(18, 25)
        if r:byte(1) ~= 0x90 or resp_mac ~= mfp.cmac8(s.kmac, '\x90' .. le16(s.rctr) .. s.ti .. b .. data) then
            return nil
        end
        return data
    end

    -- reader-side MAC'd write of one block (opcode 0xA3 plain or 0xA1 default);
    -- returns true on verified ack
    local function write1(card, s, op, block_num, data)
        local body = string.char(block_num, 0) .. data
        local cmd = string.format('%02x', op) .. mfp.tohex(body)
                    .. mfp.tohex(mfp.cmac8(s.kmac, string.char(op) .. le16(s.wctr) .. s.ti .. body))
        local r = mfp.unhex(card(cmd))
        s.wctr = s.wctr + 1
        return r:byte(1) == 0x90 and r:sub(2, 9) == mfp.cmac8(s.kmac, '\x90' .. le16(s.wctr) .. s.ti)
    end

    local function new_fixed_card(rblock)
        local fixed = { mfp.unhex('aabbccddeeff00112233445566778899'), mfp.unhex('0a0b0c0d') }
        local i = 0
        return sl3.new_card{ key = key, read_block = rblock,
                             rng = function() i = i + 1; return fixed[i] end }
    end

    -- correct key authenticates; session keys derived
    local function block4() return string.rep('\x04', 16) end
    local card = new_fixed_card(block4)
    local s = auth(key, card)
    ok = ok and s ~= nil and #s.kmac == 32  -- hex session MAC key

    -- MAC'd read of block 4 returns the backing-store data and a valid response MAC.
    -- Exercise both the plain opcode 0x33 and the reader's default "encrypted" 0x31.
    if s then
        ok = ok and read1(card, s, 0x33, 4) == block4()
        ok = ok and read1(card, s, 0x31, 4) == block4()
        -- MAC'd write of block 5 (0xA3), then read it back through the overlay
        local newdata = mfp.unhex('cafebabe00112233445566778899aabb')
        ok = ok and write1(card, s, 0xa3, 5, newdata)
        ok = ok and read1(card, s, 0x33, 5) == newdata
        -- default write opcode 0xA1 to block 6, read back
        local d6 = mfp.unhex('00000000111111112222222233333333')
        ok = ok and write1(card, s, 0xa1, 6, d6)
        ok = ok and read1(card, s, 0x31, 6) == d6
        -- a tampered command MAC on a 0x31 read is rejected (0x08), not ignored
        local b = string.char(4, 0, 1)
        local good = mfp.cmac8(s.kmac, '\x31' .. le16(s.rctr) .. s.ti .. b)
        local bad = good:sub(1, 7) .. string.char(good:byte(8) ~ 0xff)
        local rej = mfp.unhex(card('31' .. mfp.tohex(b) .. mfp.tohex(bad)))
        ok = ok and rej:byte(1) == 0x08
    end

    -- non-first (re-key) auth: fresh RndA/RndB and new session keys, but TI and
    -- the read/write counters carry over, and the AES uses counter/TI IVs.
    local nf_fixed = { mfp.unhex('aabbccddeeff00112233445566778899'),   -- RndB, first
                       mfp.unhex('0a0b0c0d'),                            -- TI
                       mfp.unhex('fedcba98765432100123456789abcdef') }   -- RndB, non-first
    local ni = 0
    local nfcard = sl3.new_card{ key = key, read_block = block4,
                                 rng = function() ni = ni + 1; return nf_fixed[ni] end }
    local ns = auth(key, nfcard)
    ok = ok and ns ~= nil
    if ns then
        -- advance to rctr=1, wctr=2 so the IV byte order is exercised
        ok = ok and read1(nfcard, ns, 0x33, 4) == block4()
        ok = ok and write1(nfcard, ns, 0xa3, 7, string.rep('\0', 16))
        ok = ok and write1(nfcard, ns, 0xa3, 8, string.rep('\0', 16))
        -- phase-1 response E_ivr(RndB), pinned to the pycryptodome IVR reference
        local r76 = mfp.unhex(nfcard('764000'))
        ok = ok and r76:byte(1) == 0x90
           and mfp.tohex(r76:sub(2, 17)) == 'c686f667cd54c1c76055adb3474c9d2e'
        -- finish the handshake: reader decrypts RndB, sends RndA||RndB', checks RndA'
        local RndA = mfp.unhex('504d3320525247203230323600000000')
        local r, w = le16(ns.rctr), le16(ns.wctr)
        local ivr = r .. w .. r .. w .. r .. w .. ns.ti
        local ivw = ns.ti .. r .. w .. r .. w .. r .. w
        local RndB = mfp.cbc_dec(key, r76:sub(2, 17), ivr)
        local r2 = mfp.unhex(nfcard('72' .. mfp.tohex(mfp.cbc_enc(key, RndA .. mfp.rotl1(RndB), ivw))))
        ok = ok and r2:byte(1) == 0x90 and mfp.cbc_dec(key, r2:sub(2, 17), ivr) == mfp.rotl1(RndA)
        -- re-key the reader session; a MAC'd read now verifies only if both sides
        -- derived the same new Kmac and kept the counters in step
        local _, km = mfp.session_keys(RndA, RndB, key)
        ns.kmac = mfp.tohex(km)
        ok = ok and read1(nfcard, ns, 0x33, 4) == block4()
    end

    -- wrong key is rejected at phase 2
    ok = ok and auth('0f0e0d0c0b0a09080706050403020100', new_fixed_card(block4)) == nil

    print(ok and 'self-test OK' or 'self-test FAIL')
end

local function main(args)
    local keyhex = '00000000000000000000000000000000'
    local keynum = nil
    local uid = '11223344'
    local dumpfile = nil
    local verbose = false
    for o, a in getopt.getopt(args, 'hk:n:u:f:vt') do
        if o == 'h' then return help() end
        if o == 'k' then keyhex = a end
        if o == 'n' then keynum = tonumber(a, 16) end
        if o == 'u' then uid = a end
        if o == 'f' then dumpfile = a end
        if o == 'v' then verbose = true end
        if o == 't' then return selftest() end
    end

    if #keyhex ~= 32 or keyhex:match('^%x+$') == nil then
        return print('key must be 16 hex bytes')
    end

    -- backing store: a loaded dump, else per-block filler
    local read_block = nil
    if dumpfile then
        local hexdata, err = utils.ReadDumpFile(dumpfile)
        if hexdata == nil then
            return print(err)
        end
        local raw = mfp.unhex(hexdata)
        read_block = function(bn)
            local blk = raw:sub(bn * 16 + 1, bn * 16 + 16)
            return blk .. string.rep('\0', 16 - #blk)  -- pad past end of dump
        end
    end

    math.randomseed(os.time())

    -- tag type 15 = MIFARE Plus (ATQA 0044, SAK 20, ISO/IEC 14443-4)
    local status, err = sim.run{
        uid = uid,
        tagtype = 15,
        ats = sl3.MFP_ATS,
        answer = sl3.new_card{ key = keyhex, keynum = keynum, verbose = verbose, read_block = read_block, uid = uid },
        trace = verbose,
    }
    if err then
        print(err)
    elseif status == nil then
        print('Simulation stopped')
    else
        print(string.format('Simulation ended, status %d', status))
    end
end

main(args)
