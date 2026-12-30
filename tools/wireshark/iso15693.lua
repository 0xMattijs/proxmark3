-- SPDX-License-Identifier: GPL-3.0-or-later
-- Copyright (C) Proxmark3 contributors. See LICENSE.txt for the text of the license.
--
-- ISO/IEC 15693-3 dissector for Wireshark.
--
-- Decodes the air frames exported by the Proxmark3 client with
--     trace save -f <file> --pcapng -t 15
--
-- The export uses LINKTYPE_WIRESHARK_UPPER_PDU (252) and names this dissector
-- in-band (EXP_PDU_TAG_DISSECTOR_NAME = "pm3_iso15693"), so no manual
-- "Decode As" is needed. The payload Wireshark hands here is the Proxmark
-- pseudo-header -- version(1), event(1: 0xFE reader, 0xFF tag), length(2,
-- big-endian) -- followed by the raw ISO 15693 frame (flags, command/params,
-- 2-byte CRC).
--
-- Install: copy to the Wireshark "Personal Lua Plugins" folder
--          (Help > About Wireshark > Folders), or load ad-hoc with
--          tshark -X lua_script:iso15693.lua -r <file>.pcapng
--
-- Works with the Lua 5.2 that Wireshark/tshark bundles (uses bit32).

local p_iso15693 = Proto("pm3_iso15693", "ISO 15693")

local DIR = { [0xFE] = "Reader -> Tag", [0xFF] = "Tag -> Reader" }

local CMD = {
    [0x01] = "Inventory", [0x02] = "Stay Quiet",
    [0x20] = "Read Single Block", [0x21] = "Write Single Block",
    [0x22] = "Lock Block", [0x23] = "Read Multiple Blocks",
    [0x24] = "Write Multiple Blocks", [0x25] = "Select",
    [0x26] = "Reset to Ready", [0x27] = "Write AFI", [0x28] = "Lock AFI",
    [0x29] = "Write DSFID", [0x2A] = "Lock DSFID",
    [0x2B] = "Get System Information", [0x2C] = "Get Multiple Block Security Status",
}

local ERR = {
    [0x01] = "command not supported", [0x02] = "command not recognized",
    [0x03] = "option not supported", [0x0F] = "unknown error",
    [0x10] = "block not available", [0x11] = "block already locked",
    [0x12] = "block locked", [0x13] = "block write failed",
    [0x14] = "block lock failed",
}

local f_dir   = ProtoField.uint8("pm3_iso15693.dir", "Direction", base.HEX, DIR)
local f_flags = ProtoField.uint8("pm3_iso15693.flags", "Flags", base.HEX)
local f_fl_sub  = ProtoField.uint8("pm3_iso15693.flags.subcarrier", "Sub-carrier", base.DEC, {[0]="single",[1]="dual"}, 0x01)
local f_fl_rate = ProtoField.uint8("pm3_iso15693.flags.datarate", "Data rate", base.DEC, {[0]="low",[1]="high"}, 0x02)
local f_fl_inv  = ProtoField.uint8("pm3_iso15693.flags.inventory", "Inventory", base.DEC, nil, 0x04)
local f_fl_ext  = ProtoField.uint8("pm3_iso15693.flags.extension", "Protocol extension", base.DEC, nil, 0x08)
local f_fl_sel  = ProtoField.uint8("pm3_iso15693.flags.select", "Select", base.DEC, nil, 0x10)
local f_fl_addr = ProtoField.uint8("pm3_iso15693.flags.address", "Addressed", base.DEC, nil, 0x20)
local f_fl_opt  = ProtoField.uint8("pm3_iso15693.flags.option", "Option", base.DEC, nil, 0x40)
local f_fl_afi  = ProtoField.uint8("pm3_iso15693.flags.afi", "AFI present", base.DEC, nil, 0x10)
local f_fl_slots = ProtoField.uint8("pm3_iso15693.flags.slots", "Slots", base.DEC, {[0]="16",[1]="1"}, 0x20)
local f_cmd   = ProtoField.uint8("pm3_iso15693.cmd", "Command", base.HEX, CMD)
local f_uid   = ProtoField.bytes("pm3_iso15693.uid", "UID (LSB first)")
local f_block = ProtoField.uint16("pm3_iso15693.block", "Block number", base.DEC)
local f_nblk  = ProtoField.uint8("pm3_iso15693.block_count", "Blocks (encoded, +1)", base.DEC)
local f_afi   = ProtoField.uint8("pm3_iso15693.afi", "AFI", base.HEX)
local f_dsfid = ProtoField.uint8("pm3_iso15693.dsfid", "DSFID", base.HEX)
local f_resp_err = ProtoField.uint8("pm3_iso15693.resp.error", "Error", base.DEC, nil, 0x01)
local f_errcode  = ProtoField.uint8("pm3_iso15693.error_code", "Error code", base.HEX, ERR)
local f_secstatus = ProtoField.uint8("pm3_iso15693.block_security", "Block security status", base.HEX)
local f_blockdata = ProtoField.bytes("pm3_iso15693.block_data", "Block data")
-- Get System Information response
local f_si      = ProtoField.uint8("pm3_iso15693.sysinfo.flags", "Information flags", base.HEX)
local f_si_dsfid = ProtoField.uint8("pm3_iso15693.sysinfo.has_dsfid", "DSFID", base.DEC, nil, 0x01)
local f_si_afi   = ProtoField.uint8("pm3_iso15693.sysinfo.has_afi", "AFI", base.DEC, nil, 0x02)
local f_si_mem   = ProtoField.uint8("pm3_iso15693.sysinfo.has_memsize", "VICC memory size", base.DEC, nil, 0x04)
local f_si_icref = ProtoField.uint8("pm3_iso15693.sysinfo.has_icref", "IC reference", base.DEC, nil, 0x08)
local f_si_blocks = ProtoField.uint8("pm3_iso15693.sysinfo.blocks", "Block count (+1)", base.DEC)
local f_si_bsize  = ProtoField.uint8("pm3_iso15693.sysinfo.block_size", "Block size (+1)", base.DEC)
local f_si_icref_v = ProtoField.uint8("pm3_iso15693.sysinfo.ic_ref", "IC reference", base.HEX)
local f_data  = ProtoField.bytes("pm3_iso15693.data", "Data")
local f_crc   = ProtoField.uint16("pm3_iso15693.crc", "CRC", base.HEX)
local f_crc_ok = ProtoField.bool("pm3_iso15693.crc_ok", "CRC valid")

p_iso15693.fields = {
    f_dir, f_flags, f_fl_sub, f_fl_rate, f_fl_inv, f_fl_ext, f_fl_sel, f_fl_addr,
    f_fl_opt, f_fl_afi, f_fl_slots, f_cmd, f_uid, f_block, f_nblk, f_afi, f_dsfid,
    f_resp_err, f_errcode, f_secstatus, f_blockdata, f_si, f_si_dsfid, f_si_afi,
    f_si_mem, f_si_icref, f_si_blocks, f_si_bsize, f_si_icref_v, f_data, f_crc, f_crc_ok,
}

local ef_crc = ProtoExpert.new("pm3_iso15693.crc_bad.expert", "Bad CRC", expert.group.CHECKSUM, expert.severity.WARN)
p_iso15693.experts = { ef_crc }

-- CRC-16/X-25 (ISO/IEC 13239): poly 0x8408 reflected, init 0xFFFF, xorout 0xFFFF
local function crc15(tvb, off, len)
    local crc = 0xFFFF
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
    return bit32.bxor(crc, 0xFFFF)
end

-- Request command matched to each response frame, so the response can be
-- decoded. Proxmark traces are a single linear exchange, so one pending
-- request at a time is enough. Built on the first pass (not pinfo.visited).
local resp_req = {}
local pending = nil

local function add_sysinfo(t, tvb, pos, data_end)
    if pos >= data_end then return end
    local info = tvb(pos, 1):uint()
    local it = t:add(f_si, tvb(pos, 1))
    it:add(f_si_dsfid, tvb(pos, 1)); it:add(f_si_afi, tvb(pos, 1))
    it:add(f_si_mem, tvb(pos, 1));   it:add(f_si_icref, tvb(pos, 1))
    pos = pos + 1
    if pos + 8 <= data_end then t:add(f_uid, tvb(pos, 8)); pos = pos + 8 end
    if bit32.band(info, 0x01) ~= 0 and pos < data_end then t:add(f_dsfid, tvb(pos, 1)); pos = pos + 1 end
    if bit32.band(info, 0x02) ~= 0 and pos < data_end then t:add(f_afi, tvb(pos, 1)); pos = pos + 1 end
    if bit32.band(info, 0x04) ~= 0 and pos + 1 < data_end then
        t:add(f_si_blocks, tvb(pos, 1)); t:add(f_si_bsize, tvb(pos + 1, 1)); pos = pos + 2
    end
    if bit32.band(info, 0x08) ~= 0 and pos < data_end then t:add(f_si_icref_v, tvb(pos, 1)); pos = pos + 1 end
    return pos
end

function p_iso15693.dissector(tvb, pinfo, tree)
    local n = tvb:len()
    if n < 4 then return 0 end

    pinfo.cols.protocol = "ISO 15693"
    local t = tree:add(p_iso15693, tvb(), "ISO 15693")

    local event = tvb(1, 1):uint()
    t:add(f_dir, tvb(1, 1))
    local is_resp = (event == 0xFF)

    local flen = tvb(2, 2):uint()
    local foff = 4
    if foff + flen > n then flen = n - foff end
    if flen < 1 then return n end

    local crc_present = (flen >= 3)
    local data_end = foff + flen - (crc_present and 2 or 0)

    local flags = tvb(foff, 1):uint()
    local ext = (bit32.band(flags, 0x08) ~= 0)
    local ft = t:add(f_flags, tvb(foff, 1))
    local pos = foff + 1

    if is_resp then
        ft:add(f_resp_err, tvb(foff, 1))
        ft:add(f_fl_ext, tvb(foff, 1))
        local req
        if not pinfo.visited then
            req = pending
            pending = nil
            resp_req[pinfo.number] = req
        else
            req = resp_req[pinfo.number]
        end
        if bit32.band(flags, 0x01) ~= 0 and pos < data_end then
            t:add(f_errcode, tvb(pos, 1))
            pinfo.cols.info = string.format("Tag  ERROR: %s", ERR[tvb(pos, 1):uint()] or "reserved")
            pos = pos + 1
            if data_end > pos then t:add(f_data, tvb(pos, data_end - pos)) end
        elseif req and req.cmd == 0x01 then           -- Inventory response: DSFID + UID
            if pos < data_end then t:add(f_dsfid, tvb(pos, 1)); pos = pos + 1 end
            if pos + 8 <= data_end then t:add(f_uid, tvb(pos, 8)); pos = pos + 8 end
            pinfo.cols.info = "Tag  inventory response"
        elseif req and req.cmd == 0x2B then           -- Get System Information response
            pos = add_sysinfo(t, tvb, pos, data_end)
            pinfo.cols.info = "Tag  system information"
        elseif req and (req.cmd == 0x20 or req.cmd == 0x23) then  -- read block(s) response
            if req.option and pos < data_end then t:add(f_secstatus, tvb(pos, 1)); pos = pos + 1 end
            if data_end > pos then t:add(f_blockdata, tvb(pos, data_end - pos)) end
            pinfo.cols.info = "Tag  block data"
        else
            if data_end > pos then t:add(f_data, tvb(pos, data_end - pos)) end
            pinfo.cols.info = "Tag  response"
        end
    else
        local inventory = (bit32.band(flags, 0x04) ~= 0)
        local option = (bit32.band(flags, 0x40) ~= 0)
        ft:add(f_fl_sub, tvb(foff, 1)); ft:add(f_fl_rate, tvb(foff, 1))
        ft:add(f_fl_inv, tvb(foff, 1)); ft:add(f_fl_ext, tvb(foff, 1))
        if inventory then
            ft:add(f_fl_afi, tvb(foff, 1)); ft:add(f_fl_slots, tvb(foff, 1)); ft:add(f_fl_opt, tvb(foff, 1))
        else
            ft:add(f_fl_sel, tvb(foff, 1)); ft:add(f_fl_addr, tvb(foff, 1)); ft:add(f_fl_opt, tvb(foff, 1))
        end

        local cmd = 0xff
        if pos < data_end then cmd = tvb(pos, 1):uint(); t:add(f_cmd, tvb(pos, 1)); pos = pos + 1 end

        if not pinfo.visited then pending = { cmd = cmd, option = option } end

        if inventory and bit32.band(flags, 0x10) ~= 0 and pos < data_end then
            t:add(f_afi, tvb(pos, 1)); pos = pos + 1              -- AFI when the inventory AFI flag is set
        end
        if (not inventory) and bit32.band(flags, 0x20) ~= 0 and pos + 8 <= data_end then
            t:add(f_uid, tvb(pos, 8)); pos = pos + 8             -- addressed: UID
        end

        local blen = ext and 2 or 1
        local function read_block()
            if pos + blen <= data_end then t:add_le(f_block, tvb(pos, blen)); pos = pos + blen end
        end
        if cmd == 0x20 or cmd == 0x21 or cmd == 0x22 then
            read_block()
        elseif cmd == 0x23 or cmd == 0x24 then
            read_block()
            if pos < data_end then t:add(f_nblk, tvb(pos, 1)); pos = pos + 1 end
        end
        if data_end > pos then t:add(f_data, tvb(pos, data_end - pos)) end
        pinfo.cols.info = string.format("Rdr  %s", CMD[cmd] or string.format("cmd 0x%02x", cmd))
    end

    if crc_present then
        local calc = crc15(tvb, foff, flen - 2)
        local got = tvb(foff + flen - 2, 1):uint() + bit32.lshift(tvb(foff + flen - 1, 1):uint(), 8)
        local ct = t:add(f_crc, tvb(foff + flen - 2, 2), got)
        local ok = (calc == got)
        ct:add(f_crc_ok, ok):set_generated()
        if not ok then
            ct:add_proto_expert_info(ef_crc, string.format("CRC bad, computed 0x%04x", calc))
            pinfo.cols.info:append(" [CRC BAD]")
        end
    end
    return n
end

-- Exported-PDU names this dissector in-band; also bind DLT_USER0 directly so a
-- raw USER0 capture of the same payload still decodes.
local ok_user0, user0 = pcall(function() return wtap.USER0 end)
if ok_user0 and user0 then
    DissectorTable.get("wtap_encap"):add(user0, p_iso15693)
end
