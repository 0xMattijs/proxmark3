# PM5 field-triggered standalone capture — design proposal

> **Status:** proposal / not implemented. This records a design for discussion;
> no code exists yet. It builds on the `hw fielddetect` field detector
> (commits adding FPGA HF major mode 6, the antenna-LED output, and the
> low-power `--gap` duty cycle).

## Motivation

`hw fielddetect` gives the PM5 a passive primitive: *is an external HF/LF
reader field present right now?*, answered without transmitting, and cheap
enough (duty-cycled) to run on battery. On its own it only indicates. The
obvious next step is to make presence a **trigger**: idle in the low-power
detector and, when a reader energizes, automatically capture the encounter,
store it, and go back to watching. "Arm and forget" — clip the PM5 on and let
it record reader encounters with no host attached.

## Non-goals

- Real-time decode or exfiltration of captured data.
- Active attacks by default. Detection is passive; the default trigger
  (a sniffer) keeps the device silent. Active read/emulate is opt-in only.
- True event-driven hardware wake. The FPGA's only break-out signals
  (`DBG1`/`DBG2`) go to a PCB debug port, not the MCU, and the sole FPGA<->MCU
  link is the SPI data bus, which cannot wake the core from Stop. The duty
  cycle is therefore the power floor: the CPU still wakes every gap to sample.

## Architecture

A new standalone mod (working name `hf_fieldtrig`) implementing the standard
`RunMod()`/`ModInfo()` contract in `armsrc/Standalone/`, entered the usual way
(a ~1 s button hold in `AppMain`, or `CMD_STANDALONE` from the client).

```
RunMod():
  on entry:   release the entry clock-boost so detect can downclock / WFI
  loop:
    duty-cycle detect        # field-detect mode 6, PAN_EN off in the gap, core WFI
    if field present (debounced over N windows):
        pm5_power_boost()     # the sniffer needs the full 288 MHz
        arm the matching sniffer
        capture to BigBuf until: field gone | timeout | buffer full
        persist the trace; bump a counter; LED "captured"
        pm5_power_unboost()
    if BUTTON_HOLD: break     # exit back to normal command mode
```

## Reuse (already built and hardware-validated)

- **Detection + low power:** the field-detect mode (FPGA major mode 6) and its
  `--gap` duty cycle — `PAN_EN` analog gating via `conf_word[0]` plus the
  existing `pm5_power_idle()` 1 ms WFI core-halt. The sentinel idle is the duty
  loop already validated on hardware (~76 % core-halt during detection).
- **Indication:** antenna HFLED/LFLED through the `ant` module, plus the four
  standalone status `LED()`s.
- **Capture:** an existing sniffer mod as the template. `hf_14asniff.c` is the
  first target — passive, matching the "transmit nothing until triggered" ethos.
- **Exit:** `BUTTON_HELD(500) == BUTTON_HOLD`, as in `hf_mfcsim`.

## Open questions / hard parts (decide before coding)

1. **PM5 standalone is currently disabled** ("disabled for now, to ease
   debugging", *Getting Started with the PM5*). This mod is blocked until PM5
   standalone is re-enabled upstream — the biggest external dependency.
2. **Power vs. the entry boost.** `AppMain` calls `pm5_power_boost()` before
   `RunMod()`, pinning 288 MHz for the whole mod, which would defeat the
   low-power idle. The mod must *release* that boost while detecting and
   re-take it only around the triggered capture — unusual for a mod, and the
   timing-sensitive sniff code must run only after the re-boost.
3. **Passive stays passive.** A sniff trigger keeps the device silent and
   covert; an active read/emulate trigger does not. Default to sniff-only;
   gate active operations behind an explicit opt-in.
4. **Latency vs. missed events.** The gap sets detection latency. A brief
   reader poll can end before the sniffer arms. Debounce (require N consecutive
   present windows) suppresses spurious triggers but widens the miss window — a
   tunable tradeoff, not free.
5. **Storage policy.** BigBuf is RAM and is lost on power-off. Persisting to
   onboard flash / SPIFFS makes captures survivable and retrievable later via
   the client, but needs a rotation/overwrite policy and a size budget.
6. **Band arbitration.** Detection is dual-band; the single PM5 bitstream is
   already loaded, but the sniffer differs per band (HF 14a vs. LF). Decide
   HF-first vs. selectable.
7. **BWM `data_available()` gotcha.** The capture loop must be button- and
   time-bounded, never host-abort-bounded, or it dies instantly on a
   `PLATFORM_EXTRAS=BWM` build.

## Scope options

- **A — minimal (proof):** HF field -> HF 14a sniff to BigBuf -> stop on
  field-gone -> keep in RAM, LED signals "captured," retrieve with `trace list`
  after plugging in. No flash. Smallest loop that proves the trigger.
- **B — +persistence:** multiple captures to SPIFFS with a sequence/counter,
  retrievable later; the real "arm and forget" version.
- **C — +multi-band / selectable op:** LF trigger -> LF sniff; choose the
  triggered operation.

Recommended start: **Scope A**, behind the PM5-standalone gate, as its own
branch/PR separate from the field-detect PR.

## Rough effort

Moderate. The detect, power, and LED pieces exist and are validated; the new
work is one standalone mod file (borrowing `hf_14asniff`), the arm / boost /
capture / store glue, debounce tuning, and bench validation — plus the upstream
prerequisite of re-enabling PM5 standalone, which is out of this project's hands.
