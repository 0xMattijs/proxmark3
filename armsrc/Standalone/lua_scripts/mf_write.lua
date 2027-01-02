-- LF_LUA sample: MIFARE Classic write round-trip self-test on block 1.
-- Put a MIFARE Classic card on the antenna and run:
--   hw standalone -b mf_write
-- Reads block 1, writes a known pattern, verifies it, then restores the
-- original and verifies that. LED C triple-blink = PASS, LED B = failed.
--
-- Writes to block 1 (a data block in sector 0) with the default key A. It
-- restores the original before finishing, but a card whose block 1 is not
-- readable/writable with the default key will fail safely at the first step.
--
-- Keys are 6-byte strings and block data is a 16-byte string, because Lua
-- integers are 32-bit here and cannot hold a 48-bit key.

local KEY = "\xFF\xFF\xFF\xFF\xFF\xFF"   -- default MIFARE key
local BLK = 1
local PAT = "\xA5\x5A\xDE\xAD\xBE\xEF\x01\x02\x03\x04\xF0\x0D\xCA\xFE\x13\x37"

local function tohex(s)
    local h = ""
    for i = 1, #s do h = h .. string.format("%02x", string.byte(s, i)) end
    return h
end

local function fail(msg)
    pm3.hf_off()
    pm3.print("[lua] mf_write: FAIL " .. msg)
    for i = 1, 6 do pm3.led(pm3.LED_B); pm3.delay(120); pm3.ledsoff(); pm3.delay(120) end
end

pm3.hf_init()
pm3.led(pm3.LED_A)

local orig, err = pm3.mf_rdbl(BLK, pm3.MF_KEY_A, KEY)
if not orig then return fail("read orig: " .. err) end
pm3.print("[lua] orig  " .. tohex(orig))

local ok, werr = pm3.mf_wrbl(BLK, pm3.MF_KEY_A, KEY, PAT)
if not ok then return fail("write pattern: " .. werr) end

local rb = pm3.mf_rdbl(BLK, pm3.MF_KEY_A, KEY)
if not rb then return fail("read-after-write") end
pm3.print("[lua] wrote " .. tohex(rb))
if rb ~= PAT then return fail("pattern mismatch") end

local ok2, rerr = pm3.mf_wrbl(BLK, pm3.MF_KEY_A, KEY, orig)
if not ok2 then return fail("restore: " .. rerr) end

local rb2 = pm3.mf_rdbl(BLK, pm3.MF_KEY_A, KEY)
pm3.hf_off()
if not rb2 then return fail("read-after-restore") end
pm3.print("[lua] restd " .. tohex(rb2))
if rb2 ~= orig then return fail("restore mismatch") end

pm3.print("[lua] mf_write: PASS")
for i = 1, 3 do pm3.led(pm3.LED_C); pm3.delay(300); pm3.ledsoff(); pm3.delay(150) end
