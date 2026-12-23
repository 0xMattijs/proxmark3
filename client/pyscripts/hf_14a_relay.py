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

Usage:
    # direct TCP (same LAN, port-forward or IPv6): leech listens, ghost connects
    script run hf_14a_relay.py --leech --listen 9000
    script run hf_14a_relay.py --ghost --connect 192.168.1.2 9000
    # NAT-to-NAT: UDP hole punch via a rendezvous both peers can reach
    script run hf_14a_relay.py --leech --rendezvous rv.example 9000 --room myjob
    script run hf_14a_relay.py --ghost --rendezvous rv.example 9000 --room myjob
    # prove the transport without hardware (TCP and UDP):
    script run hf_14a_relay.py -t

Transport tiers (see the roadmap): direct socket (TCP, default), and
hole-punched peer-to-peer (UDP, --rendezvous) in relay_udp. A relayed fallback
for double-symmetric NAT is future work. pm3 is imported lazily so -t runs
without a device.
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
# cmd u16 + status i8 on the reply. -> ((sel, data), None) or (None, reason).
def _parse_reader_reply(resp):
    if not resp:
        return None, 'no reply from card (timeout)'
    if len(resp) < 3:
        return None, 'truncated reply header (%d bytes)' % len(resp)
    status = int.from_bytes(resp[2:3], 'little', signed=True)
    if status != 0:  # PM3_SUCCESS
        return None, 'firmware returned status %d' % status
    ng = resp[3:]
    if len(ng) < 4:
        return None, 'short reply payload (%d bytes)' % len(ng)
    (rlen,) = struct.unpack('<H', ng[0:2])
    sel = ng[2]
    return (sel, ng[4:4 + rlen]), None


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
        reply, reason = _parse_reader_reply(
            self._p.wait_for_response_timeout(CMD_HF_ISO14443A_READER, READER_TIMEOUT_MS))
        if reply is None:
            raise RuntimeError(reason)
        return reply

    def select(self):
        # select status: 0 no card, 1 OK with ATS (14443-4), 2 OK no ATS,
        # 3 proprietary anticollision (see iso14443a_select_cardEx / cmdhf14a.c)
        sel, _ = self._xfer(ISO14A_CONNECT | ISO14A_NO_DISCONNECT)
        if sel == 0:
            raise RuntimeError('no card selected')
        if sel != 1:
            raise RuntimeError('card is not ISO 14443-4 (select status %d, no ATS)' % sel)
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


# Build the transport channel for a role. requester=True is the ghost (uses
# exchange()), False is the leech (uses serve()). The ghost/leech code above is
# identical across transports; only the channel object differs.
def _open_channel(args, requester):
    if args.rendezvous:  # UDP hole punch, symmetric for both roles
        import relay_udp
        rv = (args.rendezvous[0], int(args.rendezvous[1]))
        print('relay: punching to peer via rendezvous %s:%s room %s' % (rv[0], rv[1], args.room))
        sock, peer = relay_udp.punch(rv, args.room)
        print('relay: path up with peer %s:%d' % peer)
        return relay_udp.ReliableChannel.from_socket(sock, peer)

    if requester:
        if not args.connect:
            raise SystemExit('--ghost needs --connect HOST PORT (or --rendezvous HOST PORT)')
        host, port = args.connect
        if args.udp:
            import relay_udp
            return relay_udp.ReliableChannel.connect(host, port)
        return RelayChannel.connect(host, port)

    port = args.listen if args.listen is not None else '9000'
    if args.udp:
        import relay_udp
        print('relay leech: UDP, waiting for ghost on :%s' % port)
        return relay_udp.ReliableChannel.listen('0.0.0.0', port)
    print('relay leech: TCP, waiting for ghost on :%s' % port)
    return RelayChannel.listen('0.0.0.0', port).accept()


def run_ghost(args):
    import pm3
    import sim14a_apdu
    with _open_channel(args, requester=True) as ch:
        print('relay ghost: path up, emulating to the reader')
        sim14a_apdu.run(pm3.pm3(), lambda apdu: ch.exchange(apdu),
                        uid=args.uid, tagtype=args.type, trace=args.verbose)


def run_leech(args):
    import pm3
    card = Pm3ReaderCard(pm3.pm3())
    with _open_channel(args, requester=False) as ch:
        print('relay leech: path up, selecting card')
        card.select()
        try:
            ch.serve(card.exchange)
        finally:
            card.close()


# TCP transport self-test: a leech thread serving a deterministic stateful card
# over loopback, a ghost exchanging a battery of payloads. No device, no card.
def _tcp_selftest():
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
                    if ch.exchange(apdu) != bytes([i & 0xff]) + apdu[::-1]:
                        ok = False
                        break
        finally:
            t.join()
        return ok and not err


# run the TCP and UDP transport self-tests; print one result line
def selftest():
    import relay_udp
    ok = _tcp_selftest() and relay_udp.selftest(quiet=True)
    print('self-test OK' if ok else 'self-test FAIL')
    return ok


def main():
    ap = argparse.ArgumentParser(add_help=True, description='ISO 14443-4 APDU relay over a socket')
    role = ap.add_mutually_exclusive_group()
    role.add_argument('--ghost', action='store_true', help='card side: emulate to a real reader')
    role.add_argument('--leech', action='store_true', help='reader side: drive a real card')
    where = ap.add_mutually_exclusive_group()
    where.add_argument('--connect', nargs=2, metavar=('HOST', 'PORT'), help='ghost: reach the leech directly')
    where.add_argument('--listen', nargs='?', const='9000', metavar='PORT', help='leech: wait for the ghost')
    where.add_argument('--rendezvous', nargs=2, metavar=('HOST', 'PORT'),
                       help='both roles: hole-punch to the peer via this rendezvous (implies --udp)')
    ap.add_argument('--room', default='relay', help='rendezvous room both peers share (default relay)')
    ap.add_argument('--udp', action='store_true', help='UDP transport (reliable stop-and-wait) instead of TCP')
    ap.add_argument('--uid', default='11223344', help='ghost UID hex (default 11223344)')
    ap.add_argument('--type', type=int, default=4, help='ghost tag type 1..15 (default 4; 15 = MIFARE Plus)')
    ap.add_argument('-v', '--verbose', action='store_true', help='trace each relayed APDU')
    ap.add_argument('-t', '--selftest', action='store_true', help='offline transport self-test, then exit')
    args = ap.parse_args(sys.argv[1:])

    if args.selftest:
        return 0 if selftest() else 1

    if args.rendezvous:
        args.udp = True  # hole punching is UDP only

    if args.ghost:
        run_ghost(args)
    elif args.leech:
        run_leech(args)
    else:
        ap.error('choose --ghost or --leech (or -t for the self-test)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
