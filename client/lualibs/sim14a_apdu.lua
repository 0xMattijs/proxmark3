--[[
    Host-driven ISO/IEC 14443-4 card emulation.

    The device (`hf 14a sim` with FLAG_SIM_APDU) runs the anticollision, RATS
    and WTX handshake itself and forwards every I-block's APDU to the client.
    This library hides the payload packing, the receive loop and the teardown
    so a script only has to supply an `answer` callback:

        local sim = require('sim14a_apdu')
        sim.run{
            uid = '11223344',
            answer = function(apdu)        -- apdu: uppercase hex string
                if apdu:sub(1, 4) == '00A4' then return '9000' end
                return '6D00'
            end,
        }

    The callback gets the APDU as an uppercase hex string and returns the
    answer as a hex string. No chaining: an answer must fit the reader's frame.
    Press <Enter> or the pm3 button to stop.
--]]

local cmds = require('commands')

-- hf 14a sim flags, see include/pm3_cmd.h
local FLAG_SIM_APDU = 0x2000
local FLAG_UID_IN_DATA = { [4] = 0x0010, [7] = 0x0020, [10] = 0x0030 }

-- SW "no precise diagnosis", sent when the callback gives no usable answer
local SW_UNKNOWN = '6F00'

-- poll interval while waiting for an APDU or the end of simulation
local POLL_MS = 100

-- NG data starts after the 12-byte header (u16 cmd, u16 len, u32 magic,
-- u8 status, u8 reason, u16 crc), matching commands.lua sendNG()
local NG_HDR = 'SSIccS'

-- Build the CMD_HF_ISO14443A_SIMULATE payload. Layout, little endian:
--   tagtype[1], flags[2], uid[10], exitAfter[1], rats[20],
--   ulauth_1a1_len[1], ulauth_1a2_len[1], ulauth_1a1[16], ulauth_1a2[16], ulauth_1a2_mirror[1]
-- @return hex string, or nil + error message
local function build_payload(tagtype, uid)
    if tagtype == nil or tagtype < 1 or tagtype > 15 then
        return nil, 'tag type must be 1..15'
    end

    local uidflag = FLAG_UID_IN_DATA[#uid // 2]
    if #uid % 2 ~= 0 or uidflag == nil or uid:match('^%x+$') == nil then
        return nil, 'UID must be 4, 7 or 10 hex bytes'
    end

    local flags = FLAG_SIM_APDU + uidflag
    local payload = string.format('%02X%02X%02X', tagtype, flags % 256, flags // 256)
                    ..uid..string.rep('00', 10 - #uid // 2)
                    ..string.rep('00', 1 + 20 + 2 + 32 + 1)
    return payload
end

-- @param opts  table:
--   answer    function(apdu_hex) -> answer_hex   required
--   uid       4, 7 or 10 byte UID hex string      default '11223344'
--   tagtype   sim tag type that answers RATS      default 4 (ISO/IEC 14443-4)
--   trace     print each ">> apdu   << answer"    default false
-- @return sim status on a clean end, or nil + error message
local function run(opts)
    opts = opts or {}
    if type(opts.answer) ~= 'function' then
        return nil, 'run needs an answer(apdu) callback'
    end

    local uid = opts.uid or '11223344'
    local tagtype = opts.tagtype or 4

    local payload, err = build_payload(tagtype, uid)
    if payload == nil then
        return nil, err
    end

    core.SendCommandNG(cmds.CMD_HF_ISO14443A_SIMULATE, payload)

    while true do

        if core.kbd_enter_pressed() then
            core.SendCommandNG(cmds.CMD_BREAK_LOOP, '')
            core.WaitForResponseTimeout(cmds.CMD_HF_MIFARE_SIMULATE, 1000)
            return nil, 'stopped'
        end

        local resp = core.WaitForResponseTimeout(cmds.CMD_UNKNOWN, POLL_MS)
        if resp then
            local count, cmd, length = bin.unpack(NG_HDR, resp)

            if cmd == cmds.CMD_HF_MIFARE_SIMULATE then
                local _, _, _, _, status = bin.unpack(NG_HDR, resp)
                return status
            end

            if cmd == cmds.CMD_HF_ISO14443A_SIM_APDU then
                local _, apdu = bin.unpack('H'..length, resp, count)
                apdu = apdu:upper()
                local ans = opts.answer(apdu)
                if type(ans) ~= 'string' or #ans % 2 ~= 0 or ans:match('^%x*$') == nil then
                    ans = SW_UNKNOWN
                end
                if opts.trace then
                    print('>> '..apdu..'   << '..ans)
                end
                core.SendCommandNG(cmds.CMD_HF_ISO14443A_SIM_APDU, ans)
            end
        end
    end
end

local library = {
    run = run,
    build_payload = build_payload,
    FLAG_SIM_APDU = FLAG_SIM_APDU,
    FLAG_UID_IN_DATA = FLAG_UID_IN_DATA,
}

return library
