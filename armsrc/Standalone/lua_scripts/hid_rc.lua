-- LF_LUA test: HID read -> clone on a single T55x7, no button, no card swap.
-- Write a source ID with the client first, e.g.
--   lf hid clone -w H10301 --fc 42 --cn 4242
-- then run `hw standalone -b hid_rc` with the card on the antenna.

local DECOY_HI, DECOY_LO = 0x20, 0x06ec0c86   -- H10301 FC 118 CN 1603

local function read(label)
    local hi, lo = pm3.hid_read()
    pm3.print(string.format("[lua] %-7s %x%08x", label, hi, lo))
    return hi, lo
end

local function fail(msg)
    pm3.print("[lua] hid_rc: FAIL " .. msg)
    for i = 1, 6 do
        pm3.led(pm3.LED_B); pm3.delay(120); pm3.ledsoff(); pm3.delay(120)
    end
end

pm3.lf_init()
pm3.led(pm3.LED_A)

local hi, lo = read("source")
if hi == 0 and lo == 0 then return fail("no HID read") end
if hi == DECOY_HI and lo == DECOY_LO then return fail("source equals decoy, use another ID") end

pm3.hid_clone(0, DECOY_HI, DECOY_LO, 0)
local dhi, dlo = read("decoy")
if dhi ~= DECOY_HI or dlo ~= DECOY_LO then return fail("decoy write not read back") end

pm3.hid_clone(0, hi, lo, 0)
local chi, clo = read("clone")
pm3.ledsoff()
if chi ~= hi or clo ~= lo then return fail("clone does not match source") end

pm3.print("[lua] hid_rc: PASS")
for i = 1, 3 do
    pm3.led(pm3.LED_C); pm3.delay(300); pm3.ledsoff(); pm3.delay(150)
end
