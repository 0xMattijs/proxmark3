# LF_LUA - run Lua scripts on the device

This standalone mode runs a Lua script stored in SPIFFS, so device behaviour can
be changed without reflashing. The timing-critical RF work stays in native
firmware; the script only sequences it through a small `pm3` module.

Target: PM5 (AT32F435) only. The Lua heap does not fit alongside BigBuf on the
RDV4. SPIFFS (flash) is required.

## Build

```
make clean
make PLATFORM=PM5 STANDALONE=LF_LUA
```

Cost: about 81 KB of flash for the Lua core and glue, and a 24 KB static heap
arena (tunable via `PM3_LUA_HEAP_SIZE`). Measured heap peak on hardware is
about 11 KB, so the 24 KB default leaves comfortable headroom.

## Upload a script

Scripts live in SPIFFS as `lua/<name>.lua`. Using the client:

```
[usb] pm3 --> mem spiffs upload -s armsrc/Standalone/lua_scripts/samyrun.lua -d lua/samyrun.lua
```

## Run

- `hw standalone` runs the default script, `lua/samyrun.lua`.
- `hw standalone -b <name>` runs `lua/<name>.lua`.
- On the device, tap the button (short hold ~0.3-1 s, then release) to advance
  the script's steps. On PM5 do not hold for several seconds: the power PMIC
  (AW32001E) does a long-press power-off in hardware, below the firmware, so a
  long hold switches the unit off instead of advancing the script.

Script output (`pm3.print`) appears in the client log, and errors are printed
with the Lua message. For results you want to read back *after* a standalone
run, use `pm3.log(...)` instead: it appends to a persistent RAM buffer that
survives until the next run, which you then read on the host with `hw lualog`.
This is the reliable feedback channel when no client is attached during the run
(and on BWM units where live `pm3.print` stalls during LF simulation - see
below).

## Reading results back (`hw lualog`)

A standalone script runs with no client attached, so anything it records with
`pm3.log(...)` is held in a device-side RAM buffer. After the mode exits,
reconnect the client and run:

```
[usb] pm3 --> hw lualog
[=] --- Lua result buffer (185 bytes) ---
read   2004542124
try    2004542123
...
hid_brute: done, 8 IDs simulated
```

The buffer is plain RAM (no flash wear, unlike a SPIFFS file) and is not part of
BigBuf, so it survives other commands that allocate/free BigBuf between the run
and the read. It is cleared at the start of each run (and by `pm3.log_reset()`).
Sending any command while a script is still running aborts the script, as usual,
so read the log after it finishes. This path needs firmware built with the
`LF_LUA` standalone; `hw lualog` is otherwise a no-op getter.

## Samples

In `armsrc/Standalone/lua_scripts/`:

| Script | What it does | Hardware-tested |
|---|---|---|
| `samyrun.lua` | HID Prox read then clone to T55x7, button-stepped | yes |
| `em_clone.lua` | EM410x read then clone to T55x7 | yes |
| `hid_rc.lua` | HID read-and-clone self-test on one card | yes |
| `hid_read.lua` | HID Prox read, H10301 FC/CN and parity decoded on the device | yes |
| `mf_read.lua` | MIFARE Classic select + read block 0 | yes (1K) |
| `mf_write.lua` | MIFARE Classic write round-trip on block 1 | yes (1K) |
| `hid_brute.lua` | HID ProxII descending card-number brute (simulate) | yes (see note) |
| `em_sim.lua` | EM410x emulator cycling a list of IDs (simulate) | yes (loop; see note) |
| `mf_emul.lua` | MIFARE Classic 1K emulator from a Lua-built dump | emul build yes; reader-read no (see note) |

> `mf_emul.lua` note: the emulator-memory build is verified (clear / set / get
> round-trips byte-identical, and the firmware calls the same `Mifare1ksim` path
> the native `hf mf sim` uses). A reader actually reading the emulated card is
> **not** verified: on the PM5/BWM test unit a Flipper Zero did not read it - but
> neither did the native `hf mf sim`, with a healthy HF antenna (`hw tune` ~39 V),
> so this is a Proxmark-emulation / coupling matter on that setup, not a defect in
> the Lua bindings.

## Known limitation: LF simulation and USB logging on BWM

On a BWM unit, transmitting on the LF coil (any `pm3.hid_sim`-style simulation)
stalls USB `pm3.print` output: the IN-endpoint TX completion stops registering
while the coil is driven, so prints after the first simulation are delivered
late (once coil activity stops) or not seen during the run. The mode keeps
running and finishes correctly - this only costs live log visibility, which
standalone use does not need.

The USB link stays enumerated throughout (`usb_check()` remains true), so this
is not a power/enumeration drop - it looks like the 125 kHz coil field
interfering with USB-FS signaling during transmission, not a firmware bug: an LF
*read* never triggers it, only sim does, and it clears once the sweep stops.

For sim-heavy scripts, record progress with `pm3.log(...)` (a RAM buffer, not
USB) and read it back after the run with `hw lualog`, and/or signal with the
LEDs. `hid_brute.lua` does both: its final triple-blink confirms the sweep ran,
and `hw lualog` prints every simulated ID afterwards - which is how the full
sweep was verified without relying on the live USB log.

## The `pm3` module (initial set)

| Function | Purpose |
|---|---|
| `pm3.print(...)` | log a line to the client (live, over USB) |
| `pm3.log(...)` | append a line to the persistent buffer; read with `hw lualog` |
| `pm3.log_reset()` | clear the persistent buffer (also cleared at each run start) |
| `pm3.delay(ms)` | busy delay |
| `pm3.button([ms]) -> "hold"\|"click"\|"none"` | poll the button |
| `pm3.led(mask [, ms])`, `pm3.ledsoff()` | LEDs; `pm3.LED_A..LED_D` constants |
| `pm3.host_waiting() -> bool` | true when the client sent a command (abort) |
| `pm3.lf_init()` | load the LF FPGA image |
| `pm3.hid_read() -> hi, lo` | read one HID Prox card (blocks) |
| `pm3.em410x_read() -> hi, lo` | read one EM410x card (blocks) |
| `pm3.hid_sim(hi2, hi, lo [, fmt_long [, cycles]])` | simulate an HID Prox tag |
| `pm3.hid_clone(hi2, hi, lo [, fmt_long])` | write an HID Prox card to a T55x7 |
| `pm3.em410x_sim(id_hi, id_lo [, cycles])` | emulate an EM410x tag |
| `pm3.em410x_clone(id_hi, id_lo [, clock])` | write an EM410x card to a T55x7 |
| `pm3.hf_init()`, `pm3.hf_off()` | load the HF FPGA image / turn the field off |
| `pm3.hf14a_select() -> uid` | select an ISO14443A card, returns the UID string (or nil) |
| `pm3.mf_rdbl(block, keytype, key) -> data` | MIFARE Classic read: select, Crypto1 auth, read a block |
| `pm3.mf_wrbl(block, keytype, key, data)` | MIFARE Classic write a block |
| `pm3.mf_eml_clear()` | zero the emulator memory |
| `pm3.mf_eml_set(block, data16)` | write one 16-byte block into emulator memory |
| `pm3.mf_eml_get(block) -> data16` | read one 16-byte block from emulator memory |
| `pm3.mf_sim([uid] [, exit_after_n_reads])` | emulate a MIFARE Classic 1K (UID from arg or emul block 0) |

For the MIFARE calls, `keytype` is `pm3.MF_KEY_A` or `pm3.MF_KEY_B`, `key` is a
6-byte string and `data` is a 16-byte string (Lua integers are 32-bit here and
cannot hold a 48-bit key). Read/write select and authenticate on each call, so a
script never manages card or cipher state. They return `nil, errmsg` on failure.
Read and write were verified on hardware against a MIFARE Classic 1K with the
default key (`mf_read.lua`, `mf_write.lua`).

## Notes

- Scripts are loaded as source only, never precompiled bytecode. Lua 5.4 does
  not verify bytecode, so loading an untrusted compiled chunk could corrupt
  memory.
- Only the base, coroutine, table and string libraries are available. There is
  no `os`, `io`, `math`, `debug` or `package`, and no filesystem access from Lua.
- Floats are single precision (`LUA_32BITS`).
