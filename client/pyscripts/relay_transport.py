"""
Length-prefixed APDU transport for the ISO/IEC 14443-4 relay (hf_14a_relay).

A plain TCP channel carrying one APDU per message: a 2-byte big-endian length
prefix then that many payload bytes (0..65535). The card side (ghost) is the
requester - it sends the reader's APDU and reads back the real card's answer.
The reader side (leech) is the responder - it serves each APDU with a handler.

    # leech (reader side): listen, accept one ghost, serve a card
    with RelayChannel.listen('0.0.0.0', port) as srv:
        with srv.accept() as ch:
            ch.serve(lambda apdu: card_exchange(apdu))   # apdu/return: bytes

    # ghost (card side): connect and exchange
    with RelayChannel.connect(host, port) as ch:
        answer = ch.exchange(apdu_bytes)                 # -> bytes

The transport is deliberately minimal: just the length framing, no retries and
no encryption. Those belong to whichever transport tier is chosen later (see the
roadmap: direct socket first, then hole-punched peer-to-peer, then relayed).
"""

import socket
import struct

# the 2-byte length prefix caps one message; an ISO 14443-4 APDU is far smaller
MAX_PAYLOAD = 0xFFFF


class RelayChannel:
    """One connected TCP peer, exchanging length-prefixed APDU messages."""

    def __init__(self, sock):
        self._sock = sock
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    @classmethod
    def connect(cls, host, port, timeout=None):
        return cls(socket.create_connection((host, int(port)), timeout))

    @classmethod
    def listen(cls, host, port, backlog=1):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, int(port)))
        srv.listen(backlog)
        return _RelayServer(srv)

    # read exactly n bytes, or None if the peer closed cleanly at a boundary
    def _recv_exact(self, n):
        chunks = []
        got = 0
        while got < n:
            chunk = self._sock.recv(n - got)
            if not chunk:
                if got == 0:
                    return None
                raise ConnectionError('peer closed mid-message')
            chunks.append(chunk)
            got += len(chunk)
        return b''.join(chunks)

    def _read_msg(self):
        header = self._recv_exact(2)
        if header is None:
            return None
        (length,) = struct.unpack('>H', header)
        if length == 0:
            return b''
        payload = self._recv_exact(length)
        if payload is None:
            raise ConnectionError('peer closed before payload')
        return payload

    def _write_msg(self, payload):
        if len(payload) > MAX_PAYLOAD:
            raise ValueError('payload %d exceeds %d bytes' % (len(payload), MAX_PAYLOAD))
        self._sock.sendall(struct.pack('>H', len(payload)) + payload)

    # requester side: send one APDU, return the peer's answer
    def exchange(self, apdu):
        self._write_msg(bytes(apdu))
        resp = self._read_msg()
        if resp is None:
            raise ConnectionError('peer closed before answering')
        return resp

    # responder side: answer each APDU with handler(apdu) until the peer closes
    def serve(self, handler):
        while True:
            apdu = self._read_msg()
            if apdu is None:
                return
            self._write_msg(bytes(handler(apdu)))

    def close(self):
        self._sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _RelayServer:
    """Listening socket; accept() yields a RelayChannel per connection."""

    def __init__(self, srv):
        self._srv = srv

    def accept(self):
        conn, _addr = self._srv.accept()
        return RelayChannel(conn)

    # the bound (host, port); port is the real one when 0 was requested
    def getsockname(self):
        return self._srv.getsockname()

    def close(self):
        self._srv.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
