-- LF_LUA sample: EM410x read -> clone to a T55x7, button-free.
-- Upload as lua/em_clone.lua (see doc/standalone/lf_lua.md), then run it with
-- `hw standalone -b em_clone`.
--
-- Run it with NO client attached (the native read uses a host command as its
-- abort signal). Sequence, driven by LEDs, no button presses needed:
--   1. LED A steady  - place the source EM410x card, it reads automatically.
--   2. all LEDs blink - swap window (~8 s): put a T55x7 blank on the antenna.
--   3. LED D steady  - it writes the clone to the T55x7.
--   4. LED C triple-blink - done.
-- If nothing reads in step 1, LED B flashes and the script stops.

pm3.lf_init()

-- 1) read the source EM410x (blocks until a tag is seen; no host = no abort)
pm3.led(pm3.LED_A)
local hi, lo = pm3.em410x_read()
pm3.ledsoff()

if hi == 0 and lo == 0 then
    for i = 1, 6 do
        pm3.led(pm3.LED_B); pm3.delay(120); pm3.ledsoff(); pm3.delay(120)
    end
    pm3.print("[lua] em_clone: no EM410x read, stopping")
    return
end
pm3.print(string.format("[lua] em_clone: read %x%08x", hi, lo))

-- 2) swap window (~15 s): all LEDs blink while the user places a T55x7 blank
for i = 1, 15 do
    pm3.led(pm3.LED_A + pm3.LED_B + pm3.LED_C + pm3.LED_D)
    pm3.delay(500); pm3.ledsoff(); pm3.delay(500)
end

-- 3) clone to the T55x7 now on the antenna (RF/64, as read by lf search)
pm3.led(pm3.LED_D)
local rc = pm3.em410x_clone(hi, lo, 64)
pm3.ledsoff()
pm3.print(string.format("[lua] em_clone: wrote %x%08x -> T55x7 (rc=%d)", hi, lo, rc))

-- 4) done
for i = 1, 3 do
    pm3.led(pm3.LED_C); pm3.delay(300); pm3.ledsoff(); pm3.delay(150)
end
