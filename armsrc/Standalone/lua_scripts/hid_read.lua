-- LF_LUA sample: HID Prox read with H10301 26-bit decode.
-- Put an HID Prox card on the antenna and run:
--   hw standalone -b hid_read
-- Prints FC, CN and the parity check, and keeps them in pm3.log() (hw lualog).
-- LED A while reading, LED C triple-blink = valid read, LED B = failed.

local function blink(led, n)
    for i = 1, n do
        pm3.led(led); pm3.delay(150); pm3.ledsoff(); pm3.delay(150)
    end
end

local function ones(v, from, to)
    local n = 0
    for b = from, to do n = n + ((v >> b) & 1) end
    return n
end

pm3.lf_init()
pm3.led(pm3.LED_A)
pm3.print("[lua] hid_read: hold an HID Prox card on the antenna")
local hi, lo = pm3.hid_read()
pm3.ledsoff()

if hi == 0 and lo == 0 then
    pm3.print("[lua] hid_read: no card read")
    pm3.log("no card read")
    blink(pm3.LED_B, 3)
    return
end

local raw = string.format("%x%08x", hi, lo)
pm3.print("[lua] hid_read: raw " .. raw)

-- bit 26 marks the 26-bit format
if (lo >> 26) ~= 1 then
    pm3.log("raw " .. raw .. ", not H10301")
    blink(pm3.LED_C, 1)
    return
end

local fc = (lo >> 17) & 0xFF
local cn = (lo >> 1) & 0xFFFF
local even_ok = ones(lo, 13, 25) % 2 == 0
local odd_ok = ones(lo, 0, 12) % 2 == 1
local parity = (even_ok and odd_ok) and "ok" or "BAD"

local line = string.format("H10301 FC %d CN %d parity %s raw %s", fc, cn, parity, raw)
pm3.print("[lua] hid_read: " .. line)
pm3.log(line)
blink(parity == "ok" and pm3.LED_C or pm3.LED_B, 3)
