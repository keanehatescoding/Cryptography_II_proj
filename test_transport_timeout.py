"""Unit tests for transport.recv_exact's optional read deadline.

The deadline exists so a peer cannot hold a reader forever by sending a
frame one byte at a time (each byte would reset a per-recv socket
timeout). These tests use a fake socket, a fake clock and a fake select so
they assert the deadline arithmetic deterministically, without real
sleeps.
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


class FakeSelector:
    def __init__(self, readable=True):
        self.readable = readable
        self.timeouts = []
        self.registered = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def register(self, sock, events):
        self.registered.append((sock, events))

    def select(self, timeout=None):
        self.timeouts.append(timeout)
        return [(1, 1)] if self.readable else []


def patch_clock(monkeypatch, times):
    monkeypatch.setattr(transport.time, "monotonic", FakeClock(times))


def patch_select(monkeypatch, fake=None):
    fake = fake or FakeSelector()
    monkeypatch.setattr(transport.selectors, "DefaultSelector", lambda: fake)
    return fake


def test_recv_exact_deadline_is_total_not_per_recv(monkeypatch):
    # One byte per recv: a per-call timeout would reset forever. The
    # deadline must be measured from the first byte received instead.
    sock = FakeSocket([b"a", b"b", b"c"], initial_timeout=7.0)
    patch_clock(monkeypatch, [0.0, 0.1, 0.3])
    fake_select = patch_select(monkeypatch)

    with pytest.raises(TimeoutError):
        transport.recv_exact(sock, 3, timeout=0.2)

    assert sock.recv_calls == 2  # third recv never happens: deadline expired
    # The wait is read-local: the socket's own timeout is never touched,
    # so a concurrent sendall() keeps the timeout it started with.
    assert sock.timeout_calls == []
    assert sock.gettimeout() == 7.0
    assert fake_select.timeouts == pytest.approx([0.1])


def test_recv_exact_waits_without_a_deadline_before_data_arrives(monkeypatch):
    # The deadline is only armed after the peer has sent something, so a
    # quiet connection is not killed just for being idle.
    sock = FakeSocket([b"ok"])
    patch_clock(monkeypatch, [0.0])
    fake_select = patch_select(monkeypatch)

    assert transport.recv_exact(sock, 2, timeout=0.2) == b"ok"
    assert fake_select.timeouts == []
    assert sock.timeout_calls == []


def test_recv_exact_times_out_when_select_deadline_expires(monkeypatch):
    # Once a read has started, an unreadable socket must not extend the
    # deadline: the remaining budget is handed to select and its failure
    # surfaces as TimeoutError.
    sock = FakeSocket([b"a", b"b"])
    patch_clock(monkeypatch, [0.0, 0.2])
    fake_select = patch_select(monkeypatch, FakeSelector(readable=False))

    with pytest.raises(TimeoutError):
        transport.recv_exact(sock, 2, timeout=1.0)

    assert sock.recv_calls == 1
    assert fake_select.timeouts == pytest.approx([0.8])


def test_recv_bytes_shares_one_deadline_across_header_and_payload(monkeypatch):
    # The header arrives immediately, then the payload trickles. The
    # payload's first byte must not restart the clock: the whole frame has
    # one budget from the first header byte.
    frame = (2).to_bytes(transport.HEADER_SIZE, "big") + b"hi"
    sock = FakeSocket([frame[: transport.HEADER_SIZE], b"h", b"i"])
    patch_clock(monkeypatch, [0.0, 0.6, 1.1])
    fake_select = patch_select(monkeypatch)

    with pytest.raises(TimeoutError):
        transport.recv_bytes(sock, timeout=1.0)

    assert sock.recv_calls == 2  # header + first payload byte
    assert fake_select.timeouts == pytest.approx([0.4])


def test_recv_bytes_without_timeout_never_waits_on_select(monkeypatch):
    frame = (2).to_bytes(transport.HEADER_SIZE, "big") + b"hi"
    sock = FakeSocket([frame])
    fake_select = patch_select(monkeypatch)

    assert transport.recv_bytes(sock) == b"hi"
    assert fake_select.timeouts == []
    assert sock.timeout_calls == []
