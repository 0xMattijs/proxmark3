--[[
    MIFARE Plus SL3 card model, host side.

    new_card{} returns an answer(apdu) callback for sim14a_apdu.run. It runs the
    AES first-authentication three-pass against a configured key:

        AuthFirst   0x70 / 0x73   -> 90 || E(RndB)
        AuthContinue 0x72 ..32B    -> 90 || E(TI || RndA' || caps), or an error

    A reader that holds the key completes the handshake and the model derives the
    session keys (Kenc, Kmac) and resets the R/W counters.

    After auth it answers plain MAC'd reads (the 0x32/0x33/0x36/0x37 family: data
    in the clear, command and/or response CMAC'd) from a backing store, keeping
    the read counter in step so the response MAC verifies. Encrypted reads and
    all writes are not answered yet (MFP status 0x0B); non-first auth (0x76) is
    not supported.

    The crypto mirrors the reader side in client/src/mifare/mifare4.c.

    opts:
      key         16 byte AES key, hex string               required
      keynum      key number the reader must request        default: accept any
      verbose     print each auth step                      default false
      rng         function(n) -> n raw random bytes         default os.time-seeded
      read_block  function(blockNum) -> 16 raw bytes        default: block num filler
--]]

local mfp = require('mfp_crypto')

-- MFP status bytes, see client/src/mifare/mifare4.c
local MFP_OK            = '90'
local MFP_ERR_AUTH      = '06'  -- access/auth failure
local MFP_ERR_BADMAC    = '08'  -- invalid MAC in command
local MFP_ERR_BADKEYNUM = '09'  -- key number not valid
local MFP_ERR_BADSTATE  = '0b'  -- command not available at current card state

local M = {}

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
    local read_block = opts.read_block or function(bn) return string.rep(string.char(bn % 256), 16) end
    local caps = string.rep('\0', 6)  -- PICCap2 / PCDCap2, not meaningful here
    local st = {}

    local function log(fmt, ...)
        if opts.verbose then print(string.format(fmt, ...)) end
    end

    local function le16(n)
        return string.char(n & 0xff, (n >> 8) & 0xff)
    end

    return function(apdu)
        local raw = mfp.unhex(apdu)
        local cmd = raw:byte(1)

        if cmd == 0x70 or cmd == 0x73 then          -- AuthenticateFirst
            st.rndb = nil
            local kn = raw:byte(2) + raw:byte(3) * 256  -- key number, little-endian
            if keynum and kn ~= keynum then
                log('auth: reader asked key %04X, configured %04X', kn, keynum)
                return MFP_ERR_BADKEYNUM
            end
            st.rndb = rng(16)
            log('> AuthFirst key %04X  RndB %s', kn, mfp.tohex(st.rndb))
            return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, st.rndb))

        elseif cmd == 0x72 then                     -- AuthenticateContinue
            if not st.rndb or #raw ~= 33 then
                return MFP_ERR_BADSTATE
            end
            local dec = mfp.cbc_dec(keyhex, raw:sub(2, 33))
            local rnda, rndbp = dec:sub(1, 16), dec:sub(17, 32)
            if rndbp ~= mfp.rotl1(st.rndb) then
                log('auth: RndB rotation wrong, reader does not hold the key')
                st.rndb = nil
                return MFP_ERR_AUTH
            end
            local ti = rng(4)
            local kenc, kmac = mfp.session_keys(rnda, st.rndb, keyhex)
            st.authed, st.ti, st.kenc, st.kmac, st.rctr, st.wctr = true, ti, kenc, kmac, 0, 0
            log('authenticated  TI %s  Kenc %s  Kmac %s',
                mfp.tohex(ti), mfp.tohex(kenc), mfp.tohex(kmac))
            local pt = ti .. mfp.rotl1(rnda) .. caps .. caps
            return MFP_OK .. mfp.tohex(mfp.cbc_enc(keyhex, pt))

        elseif cmd >= 0x30 and cmd <= 0x37 then     -- Read family
            if not st.authed then
                return MFP_ERR_BADSTATE
            end
            -- flag bits off the 0x31 base: 0x02 plain, 0x01 MAC in reply, 0x04 MAC on command
            local plain = (cmd & 0x02) ~= 0
            local mac_resp = (cmd & 0x01) ~= 0
            local mac_cmd = (cmd & 0x04) ~= 0
            if not plain then
                log('read %02X is encrypted, not implemented', cmd)
                return MFP_ERR_BADSTATE
            end
            local kmh = mfp.tohex(st.kmac)  -- cmac8 takes a hex key
            local block_num, block_count = raw:byte(2), raw:byte(4)
            if mac_cmd then
                if #raw ~= 12 then return MFP_ERR_BADSTATE end
                local macin = raw:sub(1, 1) .. le16(st.rctr) .. st.ti .. raw:sub(2, 4)
                if raw:sub(5, 12) ~= mfp.cmac8(kmh, macin) then
                    log('read: bad command MAC on block %d', block_num)
                    return MFP_ERR_BADMAC
                end
            end
            st.rctr = st.rctr + 1
            local parts = {}
            for i = 0, block_count - 1 do
                parts[#parts + 1] = read_block(block_num + i)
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
        end

        log('cmd %02X not answered (secure messaging not implemented)', cmd)
        return MFP_ERR_BADSTATE
    end
end

return M
