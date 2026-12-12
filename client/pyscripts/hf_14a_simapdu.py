#!/usr/bin/env python3
"""
Host-driven ISO/IEC 14443-4 card emulation, Python counterpart of
luascripts/hf_14a_simapdu.lua.

The device (`hf 14a sim` with FLAG_SIM_APDU) runs the anticollision, RATS and
WTX handshake itself and forwards every I-block's APDU to this script, which
sends the answer back. This example answers SELECT with 9000 and anything else
with 6D00; put your own logic in answer(). No chaining: an answer must fit the
reader's frame.

    [usb] pm3 --> script run hf_14a_simapdu.py
    [usb] pm3 --> script run hf_14a_simapdu.py -u 11223344556677
    [usb] pm3 --> script run hf_14a_simapdu.py -t 11 -u 11223344

Press Ctrl-C or the pm3 button to stop.
"""

import sys
import struct
import argparse

# NG command ids, see include/pm3_cmd.h
CMD_HF_ISO14443A_SIMULATE = 0x0384
CMD_HF_ISO14443A_SIM_APDU = 0x038D
CMD_HF_MIFARE_SIMULATE = 0x0610
CMD_BREAK_LOOP = 0x0118
CMD_UNKNOWN = 0xFFFF

# hf 14a sim flags, see include/pm3_cmd.h
FLAG_SIM_APDU = 0x2000
FLAG_UID_IN_DATA = {4: 0x0010, 7: 0x0020, 10: 0x0030}

# SW "no precise diagnosis", sent when answer() gives no usable reply
SW_UNKNOWN = bytes.fromhex('6F00')


# APDU in, answer out, both bytes
def answer(apdu):
    if apdu[:2] == bytes.fromhex('00A4'):
        return bytes.fromhex('9000')
    return bytes.fromhex('6D00')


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


def main():
    import pm3

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-t', '--type', type=lambda x: int(x, 0), default=4,
                    help='sim tag type that answers RATS, not 1 or 2 (default 4, ISO/IEC 14443-4)')
    ap.add_argument('-u', '--uid', default='11223344', help='4, 7 or 10 byte UID (default 11223344)')
    args = ap.parse_args(sys.argv[1:])

    try:
        uid = bytes.fromhex(args.uid)
        payload = build_payload(args.type, uid)
    except ValueError as e:
        print(e)
        return

    p = pm3.pm3()
    p.send_command_ng(CMD_HF_ISO14443A_SIMULATE, payload)
    print('Press Ctrl-C or the pm3 button to stop')

    try:
        while True:
            resp = p.wait_for_response_timeout(CMD_UNKNOWN, 100)
            if not resp:
                continue

            # cmd (2, LE), status (signed), then the forwarded data
            cmd, status = struct.unpack('<Hb', resp[:3])
            data = resp[3:]

            if cmd == CMD_HF_MIFARE_SIMULATE:
                print('Simulation ended, status %d' % status)
                break

            if cmd == CMD_HF_ISO14443A_SIM_APDU:
                ans = answer(data)
                if not isinstance(ans, (bytes, bytearray)) or len(ans) < 2:
                    ans = SW_UNKNOWN
                print('>> %s   << %s' % (data.hex().upper(), bytes(ans).hex().upper()))
                p.send_command_ng(CMD_HF_ISO14443A_SIM_APDU, bytes(ans))
    except KeyboardInterrupt:
        p.send_command_ng(CMD_BREAK_LOOP, b'')
        p.wait_for_response_timeout(CMD_HF_MIFARE_SIMULATE, 1000)
        print('stopped')


if __name__ == '__main__':
    main()
