--[[
    MIFARE Plus SL3 card model, host side.

    new_card{} returns an answer(apdu) callback for sim14a_apdu.run. It runs the
    AES authentication three-pass against a configured key:

        AuthFirst    0x70 / 0x73  -> 90 || E(RndB)
        AuthNonFirst 0x76         -> 90 || E_ivr(RndB)   (re-key in a live session)
        AuthContinue 0x72 ..32B   -> 90 || E(TI || RndA' || caps) (first), or
                                     90 || E_ivr(RndA')          (non-first)

    A reader that holds the key completes the handshake and the model derives the
    session keys (Kenc, Kmac). First auth resets TI and the R/W counters; non-first
    auth re-keys with a fresh RndA/RndB but keeps TI and the counters, and its AES
    uses the counter/TI-derived IVs (IVR for responses, IVW for commands).

    After auth it answers the read family (0x30-0x37) and the single-block write
    family (0xA0-0xA3): data in the clear, command CMAC'd, response optionally
    CMAC'd, keeping the read and write counters in step so the MACs verify. The
    "encrypted" opcodes (0x02 bit clear) are answered the same as the plain ones
    because the reader (mifare4.c) does not encipher block data; see below.
    Writes land in a write-through overlay, so a reader can write a block and
    read it back. Non-first auth (0x76) is not supported.

    The crypto mirrors the reader side in client/src/mifare/mifare4.c.

    opts:
      key         16 byte AES key, hex string               required
      keynum      key number the reader must request        default: accept any
      verbose     print each auth step                      default false
      rng         function(n) -> n raw random bytes         default os.time-seeded
      read_block  function(blockNum) -> 16 raw bytes        default: block num filler
      write_block function(blockNum, data16)                default: overlay only
--]]

local mfp = require('mfp_crypto')

-- MFP status bytes, see client/src/mifare/mifare4.c
local MFP_OK            = '90'
local MFP_AF            = 'af'  -- additional frame follows (GetVersion chaining)
local MFP_ERR_AUTH      = '06'  -- access/auth failure
local MFP_ERR_BADMAC    = '08'  -- invalid MAC in command
local MFP_ERR_BADKEYNUM = '09'  -- key number not valid
local MFP_ERR_BADSTATE  = '0b'  -- command not available at current card state

-- GetVersion payload, three frames of 7/7/14 bytes (mirrors MFPGetVersion in
-- mifare4.c). HW/SW type 0x02, major 0x11, minor 0x00 = "Plus EV1" (prime.c).
-- Modeled, not captured: adjust if a real card's version differs.
local VER_HW = '04020111001a05'  -- NXP, Plus, sub 01, EV1, storage 2K, proto
local VER_SW = '04020111001a05'

-- A MIFARE Plus-shaped ATS (TL=0x0c). The device forces FSCI/FWI in APDU mode;
-- the historical bytes carry the fingerprint. Modeled: replace with a real
-- card's `hf 14a info` ATS if a reader will not classify the sim as MFP.
local MFP_ATS = '0c7577800dc1052f2f00f6d1'

-- GetVersion production frame (14 bytes): 7-byte UID as-is, else a 4-byte UID
-- marked by the 00 04 prefix the client looks for; filler for batch/week/year.
local function getver_prod(uidhex)
    local n = #uidhex // 2
    local body
    if n == 7 then
        body = uidhex
    elseif n == 4 then
        body = '0004' .. uidhex
    else
        body = string.rep('00', 7)
    end
    return (body .. string.rep('a5', 14)):sub(1, 28)
end

local M = {}
M.MFP_ATS = MFP_ATS

local function default_rng(n)
    local t = {}
    for i = 1, n do
        t[i] = string.char(math.random(0, 255))
    end
    return table.concat(t)
end

function M.new_card(opts)
    opts = opts or {}
    local keyhex = (opts.key or ''):lower()
    assert(#keyhex == 32 and keyhex:match('^%x+$'), 'key must be 16 hex bytes')
    local keynum = opts.keynum
    local rng = opts.rng or default_rng
    local prod = getver_prod((opts.uid or '11223344'):lower())  -- GetVersion frame 3
    local read_block = opts.read_block or function(bn) return string.rep(string.char(bn % 256), 16) end
    local caps = string.rep('\0', 6)  -- PICCap2 / PCDCap2, not meaningful here
    local overlay = {}  -- write-through store: block number -> 16 raw bytes
    local function get_block(bn) return overlay[bn] or read_block(bn) end
    local st = {}

    local function log(fmt, ...)
        if opts.verbose then print(string.format(fmt, ...)) end
    end

    local function le16(n)
        return string.char(n & 0xff, (n >> 8) & 0xff)
    end

    -- non-first auth IVs, from the live counters and TI (mifare4.c MifareAuth4):
    -- IVW for the reader->card command, IVR for the card->reader response.
    local function nonfirst_ivs()
        local r, w = le16(st.rctr), le16(st.wctr)
        return r .. w .. r .. w .. r .. w .. st.ti,  -- IVR (response)
               st.ti .. r .. w .. r .. w .. r .. w   -- IVW (command)
    end

    return function(apdu)
        local raw = mfp.unhex(apdu)
        local cmd = raw:byte(1)

        if cmd == 0x60 then                         -- GetVersion, frame 1 (HW)
            st.getver = 1
            return MFP_AF .. VER_HW

        elseif cmd == 0xaf then                     -- GetVersion additional frame
            if st.getver == 1 then
                st.getver = 2
                return MFP_AF .. VER_SW             -- frame 2 (SW)
            elseif st.getver == 2 then
                st.getver = nil
                return MFP_OK .. prod               -- frame 3 (production), last
            end
            return MFP_ERR_BADSTATE

        elseif cmd == 0x70 or cmd == 0x73 then      -- AuthenticateFirst
            st.rndb, st.auth_mode = nil, nil
            local kn = raw:byte(2) + raw:byte(3) * 256  -- key number, little-endian
            if keynum and kn ~= keynum then
                log('auth: reader asked key %04X, configured %04X', kn, keynum)
                return MFP_ERR_BADKEYNUM
            end
            st.rndb, st.auth_mode = rng(16), 'first'
            log('> AuthFirst key %04X  RndB %s', kn, mfp.tohex(st.rndb))
            return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, st.rndb))

        elseif cmd == 0x76 then                     -- AuthenticateNonFirst
            -- re-key inside a live session; the IVs come from its TI and counters
            if not st.authed then
                return MFP_ERR_BADSTATE
            end
            st.rndb, st.auth_mode = nil, nil
            local kn = raw:byte(2) + raw:byte(3) * 256
            if keynum and kn ~= keynum then
                log('nonfirst: reader asked key %04X, configured %04X', kn, keynum)
                return MFP_ERR_BADKEYNUM
            end
            st.rndb, st.auth_mode = rng(16), 'nonfirst'
            local ivr = nonfirst_ivs()
            log('> AuthNonFirst key %04X  RndB %s', kn, mfp.tohex(st.rndb))
            return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, st.rndb, ivr))

        elseif cmd == 0x72 then                     -- AuthenticateContinue (first or non-first)
            if not st.rndb or #raw ~= 33 then
                return MFP_ERR_BADSTATE
            end
            if st.auth_mode == 'nonfirst' then
                local ivr, ivw = nonfirst_ivs()
                local dec = mfp.cbc_dec(keyhex, raw:sub(2, 33), ivw)
                local rnda, rndbp = dec:sub(1, 16), dec:sub(17, 32)
                if rndbp ~= mfp.rotl1(st.rndb) then
                    log('nonfirst: RndB rotation wrong, reader does not hold the key')
                    st.rndb, st.auth_mode = nil, nil
                    return MFP_ERR_AUTH
                end
                -- new session keys; TI and counters continue (reader does not reset)
                st.kenc, st.kmac = mfp.session_keys(rnda, st.rndb, keyhex)
                st.rndb, st.auth_mode = nil, nil
                log('re-authenticated  Kenc %s  Kmac %s', mfp.tohex(st.kenc), mfp.tohex(st.kmac))
                return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, mfp.rotl1(rnda), ivr))
            end
            local dec = mfp.cbc_dec(keyhex, raw:sub(2, 33))
            local rnda, rndbp = dec:sub(1, 16), dec:sub(17, 32)
            if rndbp ~= mfp.rotl1(st.rndb) then
                log('auth: RndB rotation wrong, reader does not hold the key')
                st.rndb, st.auth_mode = nil, nil
                return MFP_ERR_AUTH
            end
            local ti = rng(4)
            local kenc, kmac = mfp.session_keys(rnda, st.rndb, keyhex)
            st.authed, st.ti, st.kenc, st.kmac, st.rctr, st.wctr = true, ti, kenc, kmac, 0, 0
            st.rndb, st.auth_mode = nil, nil
            log('authenticated  TI %s  Kenc %s  Kmac %s',
                mfp.tohex(ti), mfp.tohex(kenc), mfp.tohex(kmac))
            local pt = ti .. mfp.rotl1(rnda) .. caps .. caps
            return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, pt))

        elseif cmd >= 0x30 and cmd <= 0x37 then     -- Read family
            if not st.authed then
                return MFP_ERR_BADSTATE
            end
            -- bit 0x01 off the 0x31 base = MAC in reply. The "encrypted" opcodes
            -- (0x02 clear) carry plaintext block data, same as the plain ones: the
            -- reader (mifare4.c MFPReadBlock) never enciphers block data, so the
            -- sim treats both the same. Whether a command MAC is appended is read
            -- from the frame length (8-byte MAC unless the reader set 'nmc').
            local mac_resp = (cmd & 0x01) ~= 0
            local kmh = mfp.tohex(st.kmac)  -- cmac8 takes a hex key
            local block_num, block_count = raw:byte(2), raw:byte(4)
            local mac_cmd
            if #raw == 12 then
                mac_cmd = true
            elseif #raw == 4 then
                mac_cmd = false
            else
                return MFP_ERR_BADSTATE
            end
            if mac_cmd then
                local macin = raw:sub(1, 1) .. le16(st.rctr) .. st.ti .. raw:sub(2, 4)
                if raw:sub(5, 12) ~= mfp.cmac8(kmh, macin) then
                    log('read: bad command MAC on block %d', block_num)
                    return MFP_ERR_BADMAC
                end
            end
            st.rctr = st.rctr + 1
            local parts = {}
            for i = 0, block_count - 1 do
                parts[#parts + 1] = get_block(block_num + i)
            end
            local data = table.concat(parts)
            log('read block %d count %d', block_num, block_count)
            local resp = MFP_OK .. mfp.tohex(data)
            if mac_resp then
                local macin = '\x90' .. le16(st.rctr) .. st.ti
                              .. string.char(block_num, 0, block_count) .. data
                resp = resp .. mfp.tohex(mfp.cmac8(kmh, macin))
            end
            return resp

        elseif cmd >= 0xa0 and cmd <= 0xa3 then     -- Write family (single block)
            if not st.authed then
                return MFP_ERR_BADSTATE
            end
            -- bit 0x01 off the 0xA1 base = MAC in reply. As with reads, the
            -- "encrypted" opcodes (0x02 clear) carry plaintext data: mifare4.c
            -- MFPWriteBlock always puts the block on the wire in the clear. The
            -- command MAC is always present (verified against the received opcode).
            local mac_resp = (cmd & 0x01) ~= 0
            -- cmd || blockNum || blockHdr || data(16) || cmd MAC(8)
            if #raw ~= 27 then
                return MFP_ERR_BADSTATE
            end
            local kmh = mfp.tohex(st.kmac)
            local block_num, block_hdr, data = raw:byte(2), raw:byte(3), raw:sub(4, 19)
            local macin = raw:sub(1, 1) .. le16(st.wctr) .. st.ti .. raw:sub(2, 19)
            if raw:sub(20, 27) ~= mfp.cmac8(kmh, macin) then
                log('write: bad command MAC on block %d', block_num)
                return MFP_ERR_BADMAC
            end
            overlay[block_num] = data
            if opts.write_block then
                opts.write_block(block_num, data)
            end
            st.wctr = st.wctr + 1
            log('write block %d (hdr %02X)', block_num, block_hdr)
            if mac_resp then
                return MFP_OK .. mfp.tohex(mfp.cmac8(kmh, '\x90' .. le16(st.wctr) .. st.ti))
            end
            return MFP_OK
        end

        log('cmd %02X not answered (secure messaging not implemented)', cmd)
        return MFP_ERR_BADSTATE
    end
end

return M
