"""Unit tests for transport.recv_exact's optional read deadline.

The deadline exists so a peer cannot hold a reader forever by sending a
frame one byte at a time (each byte would reset a per-recv socket
timeout). These tests use a fake socket plus a fake clock so they assert
the deadline arithmetic deterministically, without real sleeps.
"""

import pytest

import transport


class FakeSocket:
    def __init__(self, chunks, initial_timeout=None):
        self._chunks = list(chunks)
        self._timeout = initial_timeout
        self.timeout_calls = []
        self.recv_calls = 0

    def gettimeout(self):
        return self._timeout

    def settimeout(self, value):
        self._timeout = value
        self.timeout_calls.append(value)

    def recv(self, n):
        self.recv_calls += 1
        if not self._chunks:
            return b""
        chunk = self._chunks.pop(0)
        if len(chunk) > n:
            self._chunks.insert(0, chunk[n:])
            return chunk[:n]
        return chunk


class FakeClock:
    def __init__(self, times):
        self._times = iter(times)

    def __call__(self):
        return next(self._times)


def test_recv_exact_deadline_is_total_not_per_recv(monkeypatch):
    # One byte per recv: a per-call timeout would reset forever. The
    # deadline must be measured from the first byte received instead.
    sock = FakeSocket([b"a", b"b", b"c"], initial_timeout=7.0)
    monkeypatch.setattr(transport.time, "monotonic", FakeClock([0.0, 0.1, 0.3]))

    with pytest.raises(TimeoutError):
        transport.recv_exact(sock, 3, timeout=0.2)

    assert sock.recv_calls == 2  # third recv never happens: deadline expired
    assert sock.gettimeout() == 7.0  # caller's socket timeout is restored


def test_recv_exact_arms_no_timeout_before_data_arrives(monkeypatch):
    # The socket timeout is only adjusted after the peer has sent
    # something, so a quiet connection is not killed just for being idle.
    sock = FakeSocket([b"ok"])
    monkeypatch.setattr(transport.time, "monotonic", lambda: 0.0)

    assert transport.recv_exact(sock, 2, timeout=0.2) == b"ok"
    assert sock.timeout_calls == []


def test_recv_bytes_applies_timeout_to_header_and_payload(monkeypatch):
    frame = (2).to_bytes(transport.HEADER_SIZE, "big") + b"hi"
    sock = FakeSocket([frame])
    seen = []
    real_recv_exact = transport.recv_exact

    def recording_recv_exact(sock_arg, n, timeout=None):
        seen.append((n, timeout))
        return real_recv_exact(sock_arg, n, timeout=timeout)

    monkeypatch.setattr(transport, "recv_exact", recording_recv_exact)
    monkeypatch.setattr(transport.time, "monotonic", lambda: 0.0)

    assert transport.recv_bytes(sock, timeout=5.0) == b"hi"
    assert seen == [(transport.HEADER_SIZE, 5.0), (2, 5.0)]
