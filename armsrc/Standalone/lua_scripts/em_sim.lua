-- LF_LUA sample: EM410x emulator, demonstrating pm3.em410x_sim.
-- Emulates a list of EM410x IDs in turn (like the LF_EM4100EMUL standalone, but
-- the ID list and behaviour are script-editable without reflashing). No card
-- needed. A short button click stops early.
--
-- Each ID is a {hi, lo} pair: hi = top 8 bits, lo = low 32 bits of the 40-bit
-- EM410x ID (Lua integers are 32-bit here, so a 40-bit ID cannot be one value).
-- Progress is recorded with pm3.log(); read it back after the run with:
--   hw lualog
local ids = {
    {0x00, 0x00001450},   -- 0000001450
    {0x56, 0x5A1140BE},   -- 565A1140BE
    {0x36, 0x5A398149},   -- 365A398149
}
local CYCLES = 20   -- waveform replays per ID (bounded, so each sim self-terminates)

pm3.lf_init()
for i = 1, #ids do
    if pm3.button() == "click" then break end
    local hi, lo = ids[i][1], ids[i][2]
    pm3.led(pm3.LED_A)
    pm3.em410x_sim(hi, lo, CYCLES)
    pm3.ledsoff()
    pm3.log(string.format("emulated %02x%08x", hi, lo))
end
pm3.log(string.format("em_sim: done, %d IDs emulated", #ids))
for i = 1, 3 do pm3.led(pm3.LED_D); pm3.delay(300); pm3.ledsoff(); pm3.delay(150) end
