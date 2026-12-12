"""
Hole-punched UDP transport for the ISO/IEC 14443-4 relay (hf_14a_relay).

The relay is turn-based - one outstanding ISO 14443-4 frame at a time - so a
single stop-and-wait reliability shim over UDP is enough, and it is exactly what
lets two peers behind NAT talk directly after a hole punch:

  - requester (ghost): send REQ(seq, apdu), wait for RESP(seq); retransmit on
    timeout. seq rises per request.
  - responder (leech): run the handler once per new seq, cache the answer, and
    resend the cached answer if the same seq arrives again (a retransmit). A
    stale or unknown seq is ignored.

That covers loss (retransmit), duplication and late arrival (seq match + cache).
UDP is used because it hole-punches through NAT far more readily than TCP; the
reliability the relay needs back is just this shim, not a stream.

`ReliableChannel` offers the same exchange()/serve() interface as the TCP
`RelayChannel`, so the relay script is identical above the transport. A tiny
rendezvous server plus punch() discover the peer's public address and open the
path; direct mode (known address, e.g. IPv6 or a port-forward) skips them.

NOTE: real NAT traversal needs two hosts behind real NATs and is not exercised
by the self-test, which runs the reliability shim (through a lossy/duplicating
filter) and the rendezvous handshake over loopback.
"""

import socket
import struct
import time

TYPE_REQ = 0x01
TYPE_RESP = 0x02
_HDR = struct.Struct('>BI')  # type, seq

MAX_PAYLOAD = 0xFFFF


class ReliableChannel:
    """Stop-and-wait reliable datagrams over UDP, for the turn-based relay."""

    def __init__(self, sock, peer=None, rto=0.3, retries=20):
        self._sock = sock
        self._peer = peer
        self._rto = rto
        self._retries = retries
        self._tx_seq = 0
        self._last_rx_seq = None
        self._last_frame = None

    @classmethod
    def connect(cls, host, port, **kw):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        return cls(s, (host, int(port)), **kw)

    @classmethod
    def listen(cls, host, port, **kw):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))
        return cls(s, None, **kw)

    @classmethod
    def from_socket(cls, sock, peer, **kw):
        return cls(sock, peer, **kw)

    # requester: send one APDU, return the peer's answer, retransmitting on loss
    def exchange(self, apdu):
        apdu = bytes(apdu)
        if len(apdu) > MAX_PAYLOAD:
            raise ValueError('payload %d exceeds %d bytes' % (len(apdu), MAX_PAYLOAD))
        self._tx_seq = (self._tx_seq + 1) & 0xFFFFFFFF
        seq = self._tx_seq
        frame = _HDR.pack(TYPE_REQ, seq) + apdu
        self._sock.settimeout(self._rto)
        for _ in range(self._retries):
            self._sock.sendto(frame, self._peer)
            deadline = time.monotonic() + self._rto
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._sock.settimeout(remaining)
                try:
                    data, _addr = self._sock.recvfrom(65535)
                except socket.timeout:
                    break
                if len(data) < _HDR.size:
                    continue
                typ, rseq = _HDR.unpack(data[:_HDR.size])
                if typ == TYPE_RESP and rseq == seq:
                    return data[_HDR.size:]
                # stale seq or stray datagram (e.g. a late PUNCH): ignore
        raise TimeoutError('no response after %d retransmits' % self._retries)

    # responder: answer each new request with handler(apdu); resend the cached
    # answer on a duplicate seq. Runs until the socket is closed. max_requests
    # bounds it for tests.
    def serve(self, handler, max_requests=None):
        served = 0
        self._sock.settimeout(None)
        while max_requests is None or served < max_requests:
            try:
                data, addr = self._sock.recvfrom(65535)
            except OSError:
                return
            if len(data) < _HDR.size:
                continue
            typ, seq = _HDR.unpack(data[:_HDR.size])
            if typ != TYPE_REQ:
                continue
            if self._peer is not None and addr != self._peer:
                continue  # pinned to one requester; ignore other sources
            if self._peer is None:
                self._peer = addr  # listen mode: pin to the first requester
            if seq == self._last_rx_seq:
                self._sock.sendto(self._last_frame, addr)  # retransmit: resend cache
                continue
            resp = bytes(handler(data[_HDR.size:]))
            self._last_frame = _HDR.pack(TYPE_RESP, seq) + resp
            self._last_rx_seq = seq
            self._sock.sendto(self._last_frame, addr)
            served += 1

    def close(self):
        self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---- rendezvous + hole punch -------------------------------------------------
# A peer sends "REG <room>" until the server has both peers of a room, then the
# server tells each the other's public address with "PEER <host> <port>". Each
# peer then sends "PUNCH" to the other until it sees the other's PUNCH, opening
# the NAT mappings. The resulting socket + peer address feed ReliableChannel.

def rendezvous_server(sock, room_ttl=60.0):
    """Run a rendezvous coordinator on an already-bound UDP socket (forever)."""
    rooms = {}  # room -> (peers, created_monotonic)
    while True:
        try:
            data, addr = sock.recvfrom(1024)
        except OSError:
            return
        # drop rooms that never completed pairing, and stale ones a late REG
        # retransmit would otherwise recreate forever
        now = time.monotonic()
        for stale in [r for r, (_, t) in rooms.items() if now - t > room_ttl]:
            rooms.pop(stale, None)
        if not data.startswith(b'REG '):
            continue
        room = data[4:]
        peers, _ = rooms.setdefault(room, ([], now))
        if addr not in peers:
            peers.append(addr)
        if len(peers) == 2:
            a, b = peers
            sock.sendto(('PEER %s %d' % a).encode(), b)
            sock.sendto(('PEER %s %d' % b).encode(), a)
            rooms.pop(room)


def punch(rendezvous, room, timeout=15.0):
    """Discover the peer via the rendezvous and hole-punch. -> (sock, peer)."""
    if isinstance(room, str):
        room = room.encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('', 0))
    deadline = time.monotonic() + timeout

    peer = None
    while peer is None and time.monotonic() < deadline:
        s.sendto(b'REG ' + room, rendezvous)
        s.settimeout(0.5)
        try:
            data, _addr = s.recvfrom(1024)
        except socket.timeout:
            continue
        if data.startswith(b'PEER '):
            host, port = data[5:].split()
            peer = (host.decode(), int(port))
    if peer is None:
        s.close()
        raise TimeoutError('rendezvous timed out for room %r' % room)

    punched = False
    while time.monotonic() < deadline:
        s.sendto(b'PUNCH', peer)
        s.settimeout(0.3)
        try:
            data, addr = s.recvfrom(1024)
        except socket.timeout:
            continue
        if data == b'PUNCH' and addr == peer:
            punched = True
            break
    if not punched:
        s.close()
        raise TimeoutError('hole punch failed to peer %s:%d' % peer)
    return s, peer


# ---- self-test ---------------------------------------------------------------

class _LossySocket:
    """Wrap a real UDP socket, dropping and duplicating sends deterministically,
    to prove the stop-and-wait retransmit and dedup without needing a real NAT."""

    def __init__(self, sock, seed, drop=0.3, dup=0.2):
        import random
        self._sock = sock
        self._rng = random.Random(seed)
        self._drop = drop
        self._dup = dup

    def sendto(self, data, addr):
        if self._rng.random() < self._drop:
            return len(data)  # pretend it was sent, then lose it
        self._sock.sendto(data, addr)
        if self._rng.random() < self._dup:
            self._sock.sendto(data, addr)
        return len(data)

    def recvfrom(self, n):
        return self._sock.recvfrom(n)

    def settimeout(self, t):
        self._sock.settimeout(t)

    def setsockopt(self, *a):
        self._sock.setsockopt(*a)

    def close(self):
        self._sock.close()


def selftest(quiet=False):
    import threading

    class _Card:
        def __init__(self):
            self.n = 0

        def exchange(self, apdu):
            self.n += 1
            return bytes([self.n & 0xff]) + apdu[::-1]

    cases = [b'', b'\x00', b'\x01\x02\x03', bytes(range(256)), b'\xaa' * 1000]
    ok = True

    # 1) reliability through a lossy, duplicating channel on both ends
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(('127.0.0.1', 0))
    leech_addr = rx.getsockname()
    leech = ReliableChannel.from_socket(_LossySocket(rx, seed=1), None, rto=0.05)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ghost = ReliableChannel.from_socket(_LossySocket(tx, seed=2), leech_addr, rto=0.05, retries=200)
    card = _Card()
    err = []

    def serve_leech():
        try:
            leech.serve(card.exchange, max_requests=len(cases))
        except Exception as e:
            err.append(e)

    t = threading.Thread(target=serve_leech)
    t.start()
    try:
        for i, apdu in enumerate(cases, start=1):
            got = ghost.exchange(apdu)
            if got != bytes([i & 0xff]) + apdu[::-1]:
                ok = False
                break
    finally:
        t.join(timeout=10)
    if err or t.is_alive():
        ok = False
    tx.close()
    rx.close()

    # 2) rendezvous + hole punch over loopback, then one exchange
    rsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rsock.bind(('127.0.0.1', 0))
    raddr = rsock.getsockname()
    rt = threading.Thread(target=rendezvous_server, args=(rsock,), daemon=True)
    rt.start()

    results = {}

    def peer(name, is_leech):
        try:
            sk, pr = punch(raddr, 'room1', timeout=5.0)
            ch = ReliableChannel.from_socket(sk, pr, rto=0.1, retries=50)
            if is_leech:
                ch.serve((lambda a: b'\x90' + a), max_requests=1)
            else:
                results['resp'] = ch.exchange(b'\x11\x22')
            sk.close()
        except Exception as e:
            results[name] = e

    pl = threading.Thread(target=peer, args=('leech', True))
    pg = threading.Thread(target=peer, args=('ghost', False))
    pl.start()
    pg.start()
    pl.join(timeout=8)
    pg.join(timeout=8)
    rsock.close()
    if results.get('resp') != b'\x90\x11\x22' or 'leech' in results or 'ghost' in results:
        ok = False

    if not quiet:
        print('self-test OK' if ok else 'self-test FAIL')
    return ok


if __name__ == '__main__':
    import sys
    sys.exit(0 if selftest() else 1)
