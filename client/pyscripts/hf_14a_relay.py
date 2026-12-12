#!/usr/bin/env python3
"""
ISO/IEC 14443-4 APDU relay between two Proxmarks over a TCP socket.

    real reader -> ghost (this pm3, emulating) -> socket -> leech (other pm3)
                -> real card -> answer back along the same path

Two roles:
  --ghost   card side: emulates a card to a real reader (hf 14a sim with
            FLAG_SIM_APDU, via sim14a_apdu) and forwards every APDU the reader
            sends over the socket to the leech.
  --leech   reader side: selects the real card once, then answers each relayed
            APDU from it.

The firmware runs anticollision/RATS and, crucially, sends S(WTX) to the real
reader while the ghost waits for the socket round trip, so no host-side timing
code is needed here. ISO 14443-4 is half-duplex with one outstanding frame, so
the relay is turn-based: latency is one socket round trip per APDU.

Usage (leech listens, ghost connects):
    # on the pm3 near the card:
    script run hf_14a_relay.py --leech --listen 9000
    # on the pm3 near the reader:
    script run hf_14a_relay.py --ghost --connect 192.168.1.2 9000
    # prove the transport without hardware:
    script run hf_14a_relay.py -t

This slice is transport only: a plain TCP socket, proven by -t. The NAT-traversal
tiers (hole-punched peer-to-peer, relayed fallback) are future work; see the
roadmap. pm3 is imported lazily so -t runs without a device.
"""

import argparse
import struct
import sys

from relay_transport import RelayChannel

# NG command id, see include/pm3_cmd.h
CMD_HF_ISO14443A_READER = 0x0385

# iso14a_command_t flags, see include/mifare.h
ISO14A_CONNECT = 1 << 0
ISO14A_NO_DISCONNECT = 1 << 1
ISO14A_APDU = 1 << 2

# generous client-side wait; the air-side timeout is the firmware's ATS FWT
READER_TIMEOUT_MS = 3000


# iso14a_raw_cmd_t: flags u32, timeout u32, wait_us u32, len u16, lenbits u16, data[]
def _reader_frame(flags, data=b''):
    return struct.pack('<IIIHH', flags, 0, 0, len(data), 0) + data


# iso14a_raw_resp_t: len u16, sel u8, rfu u8, data[]; the pm3 binding prefixes
# cmd u16 + status u8 on the reply, stripped here
def _parse_reader_reply(resp):
    if not resp or len(resp) < 3 + 4:
        return None
    ng = resp[3:]
    (rlen,) = struct.unpack('<H', ng[0:2])
    sel = ng[2]
    return sel, ng[4:4 + rlen]


class Pm3ReaderCard:
    """Leech side: drive a real ISO 14443-4 card through the pm3 reader.

    NOTE: this path needs a device and a card and is NOT exercised by the -t
    self-test. It mirrors ExchangeAPDU14a / CmdExchangeAPDU in client/src/
    cmdhf14a.c: select+RATS once, then one ISO14A_APDU exchange per APDU with
    the field held on, reassembling a chained response.
    """

    def __init__(self, p):
        self._p = p

    def _xfer(self, flags, data=b''):
        if self._p.send_command_ng(CMD_HF_ISO14443A_READER, _reader_frame(flags, data)) is False:
            raise RuntimeError('could not send reader command, is the device connected?')
        reply = _parse_reader_reply(
            self._p.wait_for_response_timeout(CMD_HF_ISO14443A_READER, READER_TIMEOUT_MS))
        if reply is None:
            raise RuntimeError('no reply from card (timeout)')
        return reply

    def select(self):
        sel, _ = self._xfer(ISO14A_CONNECT | ISO14A_NO_DISCONNECT)
        if sel == 0:
            raise RuntimeError('no ISO 14443-4 card selected')
        return sel

    def exchange(self, apdu):
        out = b''
        flags = ISO14A_APDU | ISO14A_NO_DISCONNECT
        data = bytes(apdu)
        while True:
            sel, rdata = self._xfer(flags, data)
            data = b''  # continuation frames carry no new command data
            if (sel & 0xF2) == 0xA2:  # R-block ACK: more coming, no data this frame
                continue
            if len(rdata) < 2:
                raise RuntimeError('short card response')
            out += rdata[:-2]  # strip the 2-byte CRC
            if (sel & 0x10) == 0:  # I-block chaining bit clear: last frame
                return out

    def close(self):
        try:
            self._xfer(0)  # no NO_DISCONNECT -> field drops
        except Exception:
            pass


def run_ghost(host, port, uid, tagtype, trace):
    import pm3
    import sim14a_apdu
    with RelayChannel.connect(host, port) as ch:
        print('relay ghost: connected to leech %s:%s' % (host, port))
        sim14a_apdu.run(pm3.pm3(), lambda apdu: ch.exchange(apdu),
                        uid=uid, tagtype=tagtype, trace=trace)


def run_leech(host, port):
    import pm3
    card = Pm3ReaderCard(pm3.pm3())
    with RelayChannel.listen(host, port) as srv:
        print('relay leech: listening on %s:%s' % (host, port))
        with srv.accept() as ch:
            print('relay leech: ghost connected, selecting card')
            card.select()
            try:
                ch.serve(card.exchange)
            finally:
                card.close()


# transport self-test: a leech thread serving a deterministic stateful card over
# loopback, a ghost exchanging a battery of payloads. No device, no real card.
def selftest():
    import threading

    class _TestCard:
        def __init__(self):
            self.n = 0

        def exchange(self, apdu):
            self.n += 1  # a per-call counter proves ordering and statefulness
            return bytes([self.n & 0xff]) + apdu[::-1]

    cases = [b'', b'\x00', b'\x01\x02\x03', bytes(range(256)),
             b'\xff' * 1000, bytes([(i * 7) & 0xff for i in range(5000)])]

    with RelayChannel.listen('127.0.0.1', 0) as srv:
        port = srv.getsockname()[1]
        card = _TestCard()
        err = []

        def serve():
            try:
                with srv.accept() as ch:
                    ch.serve(card.exchange)
            except Exception as e:  # surfaced after join
                err.append(e)

        t = threading.Thread(target=serve)
        t.start()
        ok = True
        try:
            with RelayChannel.connect('127.0.0.1', port) as ch:
                for i, apdu in enumerate(cases, start=1):
                    got = ch.exchange(apdu)
                    want = bytes([i & 0xff]) + apdu[::-1]
                    if got != want:
                        ok = False
                        break
        finally:
            t.join()
        if err:
            ok = False
    print('self-test OK' if ok else 'self-test FAIL')
    return ok


def main():
    ap = argparse.ArgumentParser(add_help=True, description='ISO 14443-4 APDU relay over TCP')
    role = ap.add_mutually_exclusive_group()
    role.add_argument('--ghost', action='store_true', help='card side: emulate to a real reader')
    role.add_argument('--leech', action='store_true', help='reader side: drive a real card')
    where = ap.add_mutually_exclusive_group()
    where.add_argument('--connect', nargs=2, metavar=('HOST', 'PORT'), help='connect to a leech')
    where.add_argument('--listen', nargs='?', const='9000', metavar='PORT', help='listen for a ghost')
    ap.add_argument('--uid', default='11223344', help='ghost UID hex (default 11223344)')
    ap.add_argument('--type', type=int, default=4, help='ghost tag type 1..15 (default 4; 15 = MIFARE Plus)')
    ap.add_argument('-v', '--verbose', action='store_true', help='trace each relayed APDU')
    ap.add_argument('-t', '--selftest', action='store_true', help='offline transport self-test, then exit')
    args = ap.parse_args(sys.argv[1:])

    if args.selftest:
        return 0 if selftest() else 1

    if args.ghost:
        if not args.connect:
            ap.error('--ghost needs --connect HOST PORT')
        run_ghost(args.connect[0], args.connect[1], args.uid, args.type, args.verbose)
    elif args.leech:
        port = args.listen if args.listen is not None else '9000'
        run_leech('0.0.0.0', port)
    else:
        ap.error('choose --ghost or --leech (or -t for the self-test)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
