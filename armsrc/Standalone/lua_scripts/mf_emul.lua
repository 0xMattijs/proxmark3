-- mf_emul.lua - emulate a MIFARE Classic 1K from a Lua-built dump.
--
-- Builds a full 1K image in emulator RAM (block 0 UID + all sector trailers
-- with default keys), then simulates it until the button is held or a host
-- command arrives. Read it with a phone or a second reader.
--
-- NOTE (BWM): live USB log output stalls during RF activity; this script
-- records via pm3.log, read back afterwards with `hw lualog`.

pm3.log_reset()
pm3.hf_init()

-- block 0: 4-byte UID + BCC + SAK/ATQA + manufacturer bytes
local uid = "\xde\xad\xbe\xef"
local bcc = string.char(0xde ~ 0xad ~ 0xbe ~ 0xef)
local blk0 = uid .. bcc .. "\x08\x04\x00" .. "\x62\x63\x64\x65\x66\x67\x68\x69"

-- default sector trailer: key A | access bits | key B
local trailer = "\xff\xff\xff\xff\xff\xff" .. "\xff\x07\x80\x69" .. "\xff\xff\xff\xff\xff\xff"

pm3.mf_eml_clear()
pm3.mf_eml_set(0, blk0)
-- 16 sectors, trailer is the last block of each (4*s + 3)
for s = 0, 15 do
  pm3.mf_eml_set(4 * s + 3, trailer)
end

local function hex(s) return (s:gsub(".", function(c) return string.format("%02x", string.byte(c)) end)) end
pm3.log("mf_emul: UID " .. hex(uid) .. ", emulating 1K (hold button to stop)")
pm3.led(pm3.LED_A, 0)

-- UID taken from emulator block 0; runs until host command or button
pm3.mf_sim()

pm3.ledsoff()
pm3.log("mf_emul: stopped")
for i = 1, 3 do pm3.led(pm3.LED_C, 1); pm3.delay(120); pm3.ledsoff(); pm3.delay(120) end
