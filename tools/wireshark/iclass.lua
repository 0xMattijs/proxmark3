-- SPDX-License-Identifier: GPL-3.0-or-later
-- Copyright (C) Proxmark3 contributors. See LICENSE.txt for the text of the license.
--
-- iCLASS / picopass dissector for Wireshark.
--
-- Decodes the air frames exported by the Proxmark3 client with
--     trace save -f <file> --pcapng -t iclass
--
-- iCLASS uses the ISO 15693-2 air layer with its own (picopass) command set,
-- so it needs this dedicated dissector rather than the ISO 15693-3 one. The
-- export uses LINKTYPE_WIRESHARK_UPPER_PDU (252) and names this dissector
-- in-band (EXP_PDU_TAG_DISSECTOR_NAME = "pm3_iclass"); no "Decode As" needed.
-- The payload is the Proxmark pseudo-header -- version(1), event(1: 0xFE
-- reader, 0xFF tag), length(2, big-endian) -- then the raw iCLASS frame.
--
-- Load: tshark -X lua_script:iclass.lua -r <file>.pcapng
--       or copy into the Wireshark personal Lua plugins folder.
--
-- Decode mirrors the client's annotateIclass() and iclass_CRC_check().

local p_iclass = Proto("pm3_iclass", "iCLASS / picopass")

local DIR = { [0xFE] = "Reader -> Tag", [0xFF] = "Tag -> Reader" }

local f_dir   = ProtoField.uint8("pm3_iclass.dir", "Direction", base.HEX, DIR)
local f_cmd   = ProtoField.uint8("pm3_iclass.cmd", "Command byte", base.HEX)
local f_cmdname = ProtoField.string("pm3_iclass.command", "Command")
local f_credit = ProtoField.uint8("pm3_iclass.credit", "Credit (Kc)", base.DEC, nil, 0x10)
local f_debit  = ProtoField.uint8("pm3_iclass.debit", "Debit (Kd)", base.DEC, nil, 0x80)
local f_block = ProtoField.uint8("pm3_iclass.block", "Block", base.DEC)
local f_csn   = ProtoField.bytes("pm3_iclass.csn", "CSN")
local f_anticoll = ProtoField.bytes("pm3_iclass.anticoll", "Anticollision / ASNB")
local f_epurse = ProtoField.bytes("pm3_iclass.epurse", "e-purse")
local f_rmac  = ProtoField.bytes("pm3_iclass.rmac", "Reader MAC")
local f_tmac  = ProtoField.bytes("pm3_iclass.tmac", "Tag/terminal MAC")
local f_mac   = ProtoField.bytes("pm3_iclass.mac", "MAC")
local f_blockdata = ProtoField.bytes("pm3_iclass.block_data", "Block data")
local f_data  = ProtoField.bytes("pm3_iclass.data", "Data")
local f_crc   = ProtoField.uint16("pm3_iclass.crc", "CRC", base.HEX)
local f_crc_ok = ProtoField.bool("pm3_iclass.crc_ok", "CRC valid")

p_iclass.fields = {
    f_dir, f_cmd, f_cmdname, f_credit, f_debit, f_block, f_csn, f_anticoll,
    f_epurse, f_rmac, f_tmac, f_mac, f_blockdata, f_data, f_crc, f_crc_ok,
}
local ef_crc = ProtoExpert.new("pm3_iclass.crc_bad.expert", "Bad CRC", expert.group.CHECKSUM, expert.severity.WARN)
p_iclass.experts = { ef_crc }

-- iCLASS CRC: crc16_fast(d, n, 0x4807, refin, refout) == reflected CCITT,
-- init reflect16(0x4807) = 0xE012, poly 0x8408, no xorout. Valid => residue 0.
local function crc_iclass(tvb, off, len)
    local crc = 0xE012
    for i = 0, len - 1 do
        crc = bit32.bxor(crc, tvb(off + i, 1):uint())
        for _ = 1, 8 do
            if bit32.band(crc, 1) ~= 0 then
                crc = bit32.bxor(bit32.rshift(crc, 1), 0x8408)
            else
                crc = bit32.rshift(crc, 1)
            end
        end
    end
    return crc
end

-- one pending reader command at a time (linear trace), like annotateIclass()
local resp_cmd = {}
local pending = nil

local HALT, SELECT, ACTALL, DETECT = 0x0, 0x1, 0xA, 0xF
local PAGESEL, CHECK, READ4, UPDATE, READCHECK = 0x4, 0x5, 0x6, 0x7, 0x8
local READ_OR_IDENTIFY, ACT = 0xC, 0xE

local function add_crc(t, pinfo, tvb, foff, flen, crc_off, crc_len)
    -- crc_off/crc_len: region the CRC covers (residue must be 0)
    local got = tvb(foff + flen - 2, 1):uint() + bit32.lshift(tvb(foff + flen - 1, 1):uint(), 8)
    local ct = t:add_le(f_crc, tvb(foff + flen - 2, 2))
    local ok = (crc_iclass(tvb, crc_off, crc_len) == 0)
    ct:add(f_crc_ok, ok):set_generated()
    if not ok then
        ct:add_proto_expert_info(ef_crc, "CRC bad")
        pinfo.cols.info:append(" [CRC BAD]")
    end
end

function p_iclass.dissector(tvb, pinfo, tree)
    local n = tvb:len()
    if n < 4 then return 0 end
    pinfo.cols.protocol = "iCLASS"
    local t = tree:add(p_iclass, tvb(), "iCLASS / picopass")

    local event = tvb(1, 1):uint()
    t:add(f_dir, tvb(1, 1))
    local is_resp = (event == 0xFF)

    local flen = tvb(2, 2):uint()
    local foff = 4
    if foff + flen > n then flen = n - foff end
    if flen < 1 then return n end
    local de = foff + flen            -- frame end

    if not is_resp then
        local b0 = tvb(foff, 1):uint()
        local c = bit32.band(b0, 0x0F)
        local ct = t:add(f_cmd, tvb(foff, 1))
        ct:add(f_credit, tvb(foff, 1)); ct:add(f_debit, tvb(foff, 1))
        local name, is_identify = "?", false
        if c == HALT then name = "HALT"
        elseif c == SELECT then
            name = "SELECT"
            if foff + 9 <= de then t:add(f_anticoll, tvb(foff + 1, 8)) end
        elseif c == ACTALL then name = "ACTALL"
        elseif c == ACT then name = "ACT"
        elseif c == DETECT then name = "DETECT"
        elseif c == PAGESEL then
            name = "PAGESEL"
            if foff + 1 < de then t:add(f_block, tvb(foff + 1, 1)) end
        elseif c == CHECK then
            name = "CHECK"
            if foff + 9 <= de then
                t:add(f_rmac, tvb(foff + 1, 4)); t:add(f_tmac, tvb(foff + 5, 4))
            end
        elseif c == READ4 then
            name = "READ4"
            if foff + 1 < de then t:add(f_block, tvb(foff + 1, 1)) end
        elseif c == UPDATE then
            name = "UPDATE"
            if foff + 1 < de then t:add(f_block, tvb(foff + 1, 1)) end
            if foff + 2 < de - 2 then t:add(f_data, tvb(foff + 2, de - 2 - (foff + 2))) end
        elseif c == READCHECK then
            name = (bit32.band(b0, 0x10) ~= 0) and "READCHECK[Kc]" or "READCHECK[Kd]"
            if foff + 1 < de then t:add(f_block, tvb(foff + 1, 1)) end
        elseif c == READ_OR_IDENTIFY then
            if flen > 1 then
                name = "READ"
                t:add(f_block, tvb(foff + 1, 1))
            else
                name = "IDENTIFY"; is_identify = true
            end
        end
        t:add(f_cmdname, name):set_generated()
        pinfo.cols.info = "Rdr  " .. name

        if not pinfo.visited then pending = { c = c, identify = is_identify } end

        -- reader-command CRC: present when total length is 4 or 12, over frame[1..]
        if flen == 4 or flen == 12 then
            add_crc(t, pinfo, tvb, foff, flen, foff + 1, flen - 1)
        end
    else
        local req
        if not pinfo.visited then req = pending; pending = nil; resp_cmd[pinfo.number] = req
        else req = resp_cmd[pinfo.number] end
        local rc = req and req.c or nil

        local label = "response"
        if rc == SELECT then
            if foff + 8 <= de then t:add(f_csn, tvb(foff, 8)) end; label = "CSN"
        elseif rc == READ_OR_IDENTIFY and req.identify then
            if foff + 8 <= de then t:add(f_anticoll, tvb(foff, 8)) end; label = "anticollision"
        elseif rc == READCHECK then
            if foff + 8 <= de then t:add(f_epurse, tvb(foff, 8)) end; label = "e-purse"
        elseif rc == CHECK then
            if foff + 4 <= de then t:add(f_mac, tvb(foff, 4)) end; label = "CHECK SUCCESS (MAC)"
        elseif rc == READ4 then
            if de - foff > 2 then t:add(f_blockdata, tvb(foff, de - foff - 2)) end; label = "4 blocks"
        elseif rc == READ_OR_IDENTIFY or rc == UPDATE or rc == PAGESEL then
            if de - foff > 2 then t:add(f_blockdata, tvb(foff, de - foff - 2)) end; label = "block data"
        else
            if de > foff then t:add(f_data, tvb(foff, de - foff)) end
        end
        pinfo.cols.info = "Tag  " .. label

        -- tag-response CRC: present when total length is 10 or 34, over frame[0..]
        if flen == 10 or flen == 34 then
            add_crc(t, pinfo, tvb, foff, flen, foff, flen)
        end
    end
    return n
end
