-- LF_LUA sample: MIFARE Classic read via the pm3 HF bindings.
-- Put a MIFARE Classic card on the antenna and run:
--   hw standalone -b mf_read
-- Selects the card (prints UID), then reads block 0 with the default key A
-- (FFFFFFFFFFFF). LED C triple-blink = read ok, LED B = failed.
--
-- Keys are 6-byte strings and block data is a 16-byte string, because Lua
-- integers are 32-bit here and cannot hold a 48-bit key.

local KEY = "\xFF\xFF\xFF\xFF\xFF\xFF"   -- default MIFARE key

local function tohex(s)
    local h = ""
    for i = 1, #s do h = h .. string.format("%02x", string.byte(s, i)) end
    return h
end

local function fail(msg)
    pm3.hf_off()
    pm3.print("[lua] mf_read: FAIL " .. msg)
    for i = 1, 6 do pm3.led(pm3.LED_B); pm3.delay(120); pm3.ledsoff(); pm3.delay(120) end
end

pm3.hf_init()
pm3.led(pm3.LED_A)

local uid = pm3.hf14a_select()
if not uid then return fail("no card") end
pm3.print("[lua] uid  " .. tohex(uid))

local data, err = pm3.mf_rdbl(0, pm3.MF_KEY_A, KEY)
pm3.ledsoff()
if not data then return fail("block0 " .. err) end
pm3.print("[lua] blk0 " .. tohex(data))

pm3.print("[lua] mf_read: PASS")
for i = 1, 3 do pm3.led(pm3.LED_C); pm3.delay(300); pm3.ledsoff(); pm3.delay(150) end
