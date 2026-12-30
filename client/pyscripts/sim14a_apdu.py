"""
Host-driven ISO/IEC 14443-4 card emulation, Python counterpart of the Lua
script luascripts/hf_14a_simapdu.lua.

The device (`hf 14a sim` with FLAG_SIM_APDU) runs the anticollision, RATS and
WTX handshake itself and forwards every I-block's APDU to the client. This
module hides the payload packing, the receive loop and the teardown so a script
only supplies an answer(apdu) callback and a pm3 handle:

    import pm3, sim14a_apdu
    def answer(apdu):              # apdu: bytes; return bytes
        return bytes.fromhex('9000' if apdu[:2] == bytes.fromhex('00A4') else '6D00')
    sim14a_apdu.run(pm3.pm3(), answer, uid='11223344')

The callback gets the APDU as bytes and returns the answer as bytes. No
chaining: an answer must fit the reader's frame. Stop with Ctrl-C or the pm3
button.
"""

import struct

# NG command ids, see include/pm3_cmd.h
CMD_HF_ISO14443A_SIMULATE = 0x0384
CMD_HF_ISO14443A_SIM_APDU = 0x038D
CMD_HF_MIFARE_SIMULATE = 0x0610
CMD_BREAK_LOOP = 0x0118
CMD_UNKNOWN = 0xFFFF

# hf 14a sim flags, see include/pm3_cmd.h
FLAG_SIM_APDU = 0x2000
FLAG_UID_IN_DATA = {4: 0x0010, 7: 0x0020, 10: 0x0030}

# SW "no precise diagnosis", sent when the callback gives no usable answer
SW_UNKNOWN = bytes.fromhex('6F00')

# poll interval while waiting for an APDU or the end of simulation
POLL_MS = 100


# Build the CMD_HF_ISO14443A_SIMULATE payload. Layout, little endian:
#   tagtype[1], flags[2], uid[10], exitAfter[1], rats[20],
#   ulauth_1a1_len[1], ulauth_1a2_len[1], ulauth_1a1[16], ulauth_1a2[16], ulauth_1a2_mirror[1]
def build_payload(tagtype, uid):
    if not 1 <= tagtype <= 15:
        raise ValueError('tag type must be an integer 1..15')
    uidflag = FLAG_UID_IN_DATA.get(len(uid))
    if uidflag is None:
        raise ValueError('UID must be 4, 7 or 10 bytes')
    flags = FLAG_SIM_APDU | uidflag
    return (bytes([tagtype, flags & 0xFF, (flags >> 8) & 0xFF])
            + uid + bytes(10 - len(uid))
            + bytes(1 + 20 + 2 + 32 + 1))


# an ISO 14443-4 answer is SW1SW2 at minimum, so '' and sub-2-byte are invalid
def valid_answer(ans):
    return isinstance(ans, (bytes, bytearray)) and len(ans) >= 2


def _status(resp):
    # cmd (2, LE), status (signed) ... ; None if the reply is absent/short
    if resp is None or len(resp) < 3:
        return None
    return struct.unpack('<Hb', resp[:3])[1]


# stop the device's sim loop and collect its final status, if any
def _stop(p):
    p.send_command_ng(CMD_BREAK_LOOP, b'')
    return _status(p.wait_for_response_timeout(CMD_HF_MIFARE_SIMULATE, 1000))


# Drive the emulation. `p` is a pm3 handle, `answer(apdu_bytes) -> bytes`.
# uid may be a hex string or bytes. Returns the sim status (a number), or None
# if the end was requested but no final status arrived. Raises ValueError on a
# bad UID or tag type, RuntimeError if the device never got the simulate
# command (offline).
def run(p, answer, uid='11223344', tagtype=4, trace=False):
    if isinstance(uid, str):
        uid = bytes.fromhex(uid)
    payload = build_payload(tagtype, uid)

    # bail now rather than poll forever if the command never left the client
    if p.send_command_ng(CMD_HF_ISO14443A_SIMULATE, payload) is False:
        raise RuntimeError('could not start simulation, is the device connected?')
    print('Press Ctrl-C or the pm3 button to stop')

    try:
        while True:
            resp = p.wait_for_response_timeout(CMD_UNKNOWN, POLL_MS)
            if not resp:
                continue

            cmd, status = struct.unpack('<Hb', resp[:3])
            data = resp[3:]

            if cmd == CMD_HF_MIFARE_SIMULATE:
                return status

            if cmd == CMD_HF_ISO14443A_SIM_APDU:
                ans = answer(data)
                if valid_answer(ans) is False:
                    # surface a buggy callback instead of hiding it behind 6F00
                    print('answer() returned no usable bytes, sending %s' % SW_UNKNOWN.hex().upper())
                    ans = SW_UNKNOWN
                if trace:
                    print('>> %s   << %s' % (data.hex().upper(), bytes(ans).hex().upper()))
                if p.send_command_ng(CMD_HF_ISO14443A_SIM_APDU, bytes(ans)) is False:
                    # too large for the frame, or device gone: the reader would
                    # just time out, so stop with a clear error instead
                    raise RuntimeError('could not send the %d-byte answer' % len(ans))
    except KeyboardInterrupt:
        return _stop(p)
    except Exception:
        # answer() or anything else failed: stop the device before unwinding,
        # or it stays in its sim loop until the button is pressed
        _stop(p)
        raise
