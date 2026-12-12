local getopt = require('getopt')
local ansicolors = require('ansicolors')
local sim = require('sim14a_apdu')
local sl3 = require('mfp_sl3')
local mfp = require('mfp_crypto')

copyright = ''
author = 'Claude'
version = 'v1.0.0'
desc = [[
Simulates a MIFARE Plus card at security level 3 (SL3), host-driven.
The device forwards each ISO/IEC 14443-4 command, this script answers it.

Scope: the AES first-authentication three-pass (AuthFirst 0x70/0x73,
AuthContinue 0x72). A reader that authenticates with the configured key
completes the handshake; a reader with the wrong key is rejected. Session
keys are derived but secure-messaging reads and writes are not answered yet
(they get MFP status 0x0B, "command not available"). Non-first auth (0x76)
is not supported.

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
script run hf_mfp_sim [-h] [-k <hex>] [-n <hex>] [-u <hex>] [-v] [-t]
]]
arguments = [[
    -h             this help
    -k <hex>       16 byte AES key (default all zero)
    -n <hex>       2 byte key number the reader must request, e.g. 4000 (default: accept any)
    -u <hex>       4, 7 or 10 byte UID (default 11223344)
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

-- offline self-test: pins the crypto to known vectors and runs a full first-auth
-- against the card model with a correct and a wrong key. Prints one result line.
local function selftest()
    local key = '000102030405060708090a0b0c0d0e0f'
    local rnda = mfp.unhex('000102030405060708090a0b0c0d0e0f')
    local rndb = mfp.unhex('101112131415161718191a1b1c1d1e1f')
    local kenc, kmac = mfp.session_keys(rnda, rndb, key)
    local ok = mfp.tohex(mfp.cbc_enc(key, rndb)) == '07feef74e1d5036e900eee118e949293'
             and mfp.tohex(kenc) == 'c4a061ad1ed49c60e41f1ed9709d9f8d'
             and mfp.tohex(kmac) == '1ecb47fbecc6bf77d6b0fb7e8dafaded'

    -- reader mirror of MifareAuth4, deterministic RNG injected into the card
    local function auth(readerkey)
        local RndA = mfp.unhex('504d3320525247203230323600000000')
        local fixed = { mfp.unhex('aabbccddeeff00112233445566778899'), mfp.unhex('0a0b0c0d') }
        local i = 0
        local card = sl3.new_card{ key = key, rng = function() i = i + 1; return fixed[i] end }
        local r1 = mfp.unhex(card('700040' .. '00'))
        if r1:byte(1) ~= 0x90 then return false end
        local RndB = mfp.cbc_dec(readerkey, r1:sub(2, 17))
        local r2 = mfp.unhex(card('72' .. mfp.tohex(mfp.cbc_enc(readerkey, RndA .. mfp.rotl1(RndB)))))
        return r2:byte(1) == 0x90 and mfp.cbc_dec(readerkey, r2:sub(2, 33)):sub(5, 20) == mfp.rotl1(RndA)
    end

    ok = ok and auth(key) and not auth('0f0e0d0c0b0a09080706050403020100')
    print(ok and 'self-test OK' or 'self-test FAIL')
end

local function main(args)
    local keyhex = '00000000000000000000000000000000'
    local keynum = nil
    local uid = '11223344'
    local verbose = false
    for o, a in getopt.getopt(args, 'hk:n:u:vt') do
        if o == 'h' then return help() end
        if o == 'k' then keyhex = a end
        if o == 'n' then keynum = tonumber(a, 16) end
        if o == 'u' then uid = a end
        if o == 'v' then verbose = true end
        if o == 't' then return selftest() end
    end

    if #keyhex ~= 32 or keyhex:match('^%x+$') == nil then
        return print('key must be 16 hex bytes')
    end

    math.randomseed(os.time())

    -- tag type 15 = MIFARE Plus (ATQA 0044, SAK 20, ISO/IEC 14443-4)
    local status, err = sim.run{
        uid = uid,
        tagtype = 15,
        answer = sl3.new_card{ key = keyhex, keynum = keynum, verbose = verbose },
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
