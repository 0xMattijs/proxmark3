#!/usr/bin/env python3
"""
Host-driven ISO/IEC 14443-4 card emulation, Python counterpart of
luascripts/hf_14a_simapdu.lua.

The device forwards each I-block's APDU, this script sends the answer back.
This example answers SELECT with 9000 and anything else with 6D00; put your own
logic in answer(). The receive loop lives in the sim14a_apdu module.

    [usb] pm3 --> script run hf_14a_simapdu.py
    [usb] pm3 --> script run hf_14a_simapdu.py -u 11223344556677
    [usb] pm3 --> script run hf_14a_simapdu.py -t 11 -u 11223344

Press Ctrl-C or the pm3 button to stop.
"""

import sys
import argparse

import pm3
import sim14a_apdu


# APDU in, answer out, both bytes
def answer(apdu):
    if apdu[:2] == bytes.fromhex('00A4'):
        return bytes.fromhex('9000')
    return bytes.fromhex('6D00')


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('-t', '--type', type=lambda x: int(x, 0), default=4,
                    help='sim tag type (default 4, ISO/IEC 14443-4); types 1 and 2 do not '
                         'answer RATS, so no APDU is forwarded and the script just idles')
    ap.add_argument('-u', '--uid', default='11223344', help='4, 7 or 10 byte UID (default 11223344)')
    args = ap.parse_args(sys.argv[1:])

    try:
        status = sim14a_apdu.run(pm3.pm3(), answer, uid=args.uid, tagtype=args.type, trace=True)
        if status is None:
            print('Simulation stopped')
        else:
            print('Simulation ended, status %d' % status)
    except (ValueError, RuntimeError) as e:
        print(e)


if __name__ == '__main__':
    main()
