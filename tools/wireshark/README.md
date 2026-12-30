# Proxmark3 Wireshark dissectors

## ISO 15693 (`iso15693.lua`)

Decodes ISO/IEC 15693-3 air traces in Wireshark.

### Produce a capture

```
[usb] pm3 --> trace save -f mytrace --pcapng -t 15
```

This writes `mytrace.pcapng` with link type `LINKTYPE_WIRESHARK_UPPER_PDU`
(252). Each packet names this dissector in-band, so no "Decode As" step is
needed. (ISO 14443-A/B traces use `-t 14a`/`-t 14b` etc. and decode with
Wireshark's built-in `iso14443` dissector, no plugin required.)

### Load the dissector

Ad-hoc:

```
tshark -X lua_script:iso15693.lua -r mytrace.pcapng
wireshark -X lua_script:iso15693.lua mytrace.pcapng
```

Permanently: copy `iso15693.lua` into the Wireshark "Personal Lua Plugins"
folder (Wireshark: *Help > About Wireshark > Folders*), then reload.

### What it decodes

- Direction (reader/tag) and the request/response flag bits.
- Command codes (Inventory, Read/Write/Lock block, Get System Information, ...).
- Addressed UID, 1- or 2-byte block numbers (the latter under the
  protocol-extension flag), AFI.
- Responses, matched to their request: inventory (DSFID + UID), block data
  (with the block security byte when the request set the Option flag),
  full Get System Information fields, and named error codes.
- The ISO/IEC 13239 CRC (CRC-16/X-25), flagged valid or bad.

### Limitations

- Request/response matching assumes a single linear exchange, as Proxmark
  traces are; it does not track multiple interleaved transactions.
- Manufacturer-specific (custom) commands are shown as raw data.

## iCLASS / picopass (`iclass.lua`)

Decodes iCLASS / picopass traces. iCLASS uses the ISO 15693-2 air layer with
its own (picopass) command set, so it has its own dissector.

### Produce a capture

```
[usb] pm3 --> trace save -f mytrace --pcapng -t iclass
```

Same transport as the ISO 15693 export (`LINKTYPE_WIRESHARK_UPPER_PDU`,
dissector named in-band). Load `iclass.lua` the same way as above.

### What it decodes

- Reader commands: ACTALL, ACT, HALT, SELECT, DETECT, IDENTIFY, READ, READ4,
  UPDATE, PAGESEL, READCHECK (Kd/Kc), CHECK, with block numbers and the
  credit/debit bit.
- Responses matched to their command: CSN (SELECT), anticollision (IDENTIFY),
  e-purse (READCHECK), MAC (CHECK), block data (READ/READ4/UPDATE/PAGESEL).
- The iCLASS CRC (reflected CCITT, init 0x4807), flagged valid or bad.

### Limitations

- Linear-exchange matching, as for ISO 15693 above.
- Secured UPDATE signatures and custom commands are shown as raw data.
