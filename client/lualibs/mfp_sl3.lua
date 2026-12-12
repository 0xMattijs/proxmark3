--[[
    MIFARE Plus SL3 card model, host side.

    new_card{} returns an answer(apdu) callback for sim14a_apdu.run. It runs the
    AES first-authentication three-pass against a configured key:

        AuthFirst   0x70 / 0x73   -> 90 || E(RndB)
        AuthContinue 0x72 ..32B    -> 90 || E(TI || RndA' || caps), or an error

    A reader that holds the key completes the handshake and the model derives the
    session keys (Kenc, Kmac) and resets the R/W counters. Secure-messaging reads
    and writes are not answered yet; they return MFP status 0x0B. Non-first auth
    (0x76) is not supported.

    The crypto mirrors the reader side in client/src/mifare/mifare4.c.

    opts:
      key      16 byte AES key, hex string            required
      keynum   key number the reader must request     default: accept any
      verbose  print each auth step                   default false
      rng      function(n) -> n raw random bytes      default os.time-seeded
--]]

local mfp = require('mfp_crypto')

-- MFP status bytes, see client/src/mifare/mifare4.c
local MFP_OK            = '90'
local MFP_ERR_AUTH      = '06'  -- access/auth failure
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
    local caps = string.rep('\0', 6)  -- PICCap2 / PCDCap2, not meaningful here
    local st = {}

    local function log(fmt, ...)
        if opts.verbose then print(string.format(fmt, ...)) end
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
        end

        log('cmd %02X not answered (secure messaging not implemented)', cmd)
        return MFP_ERR_BADSTATE
    end
end

return M
