-- LF_LUA sample: HID Prox read / simulate / clone, a SamyRun in Lua.
-- Upload to the device as lua/samyrun.lua (see doc/standalone/lf_lua.md), then
-- run it with `hw standalone` (default script) or `hw standalone -b samyrun`.
--
-- Hold the button to advance: read a card, then simulate it, then clone it to
-- a T55x7. A client command (any) ends the mode.

pm3.lf_init()
pm3.print("[lua] samyrun: hold button to read an HID Prox card")

local hi, lo = 0, 0
local STATE_READ, STATE_SIM, STATE_CLONE = 0, 1, 2
local state = STATE_READ

while true do
    if pm3.host_waiting() then break end
    if pm3.button(280) == "hold" then
        if state == STATE_READ then
            pm3.led(pm3.LED_A)
            hi, lo = pm3.hid_read()
            pm3.print(string.format("[lua] read  %x%08x", hi, lo))
            if hi == 0 and lo == 0 then
                pm3.print("[lua] only zeros, try again")
            else
                state = STATE_SIM
            end
        elseif state == STATE_SIM then
            pm3.led(pm3.LED_C)
            pm3.print(string.format("[lua] sim   %x%08x", hi, lo))
            pm3.hid_sim(0, hi, lo, 0, 20000)
            state = STATE_CLONE
        elseif state == STATE_CLONE then
            pm3.led(pm3.LED_D)
            pm3.print(string.format("[lua] clone %x%08x -> T55x7", hi, lo))
            pm3.hid_clone(0, hi, lo, 0)
            state = STATE_READ
        end
        pm3.ledsoff()
    end
end

pm3.print("[lua] samyrun: done")
