"""Unit tests for transport.recv_exact's optional read deadline.

The deadline exists so a peer cannot hold a reader forever by sending a
frame one byte at a time (each byte would reset a per-recv socket
timeout). These tests use a fake socket, a fake clock and a fake
readiness wait so they assert the deadline arithmetic deterministically,
without real sleeps.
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


class FakeWaiter:
    def __init__(self, readable=True):
        self.readable = readable
        self.timeouts = []

    def __call__(self, sock, timeout):
        self.timeouts.append(timeout)
        return self.readable


def patch_clock(monkeypatch, times):
    monkeypatch.setattr(transport.time, "monotonic", FakeClock(times))


def patch_wait(monkeypatch, fake=None):
    fake = fake or FakeWaiter()
    monkeypatch.setattr(transport, "_wait_readable", fake)
    return fake


def test_recv_exact_deadline_is_total_not_per_recv(monkeypatch):
    # One byte per recv: a per-call timeout would reset forever. The
    # deadline must be measured from entry, not reset by each byte.
    sock = FakeSocket([b"a", b"b", b"c"], initial_timeout=7.0)
    patch_clock(monkeypatch, [0.0, 0.0, 0.1, 0.3])
    fake_wait = patch_wait(monkeypatch)

    with pytest.raises(TimeoutError):
        transport.recv_exact(sock, 3, timeout=0.2)

    assert sock.recv_calls == 2  # third recv never happens: deadline expired
    # The wait is read-local: the socket's own timeout is never touched,
    # so a concurrent sendall() keeps the timeout it started with.
    assert sock.timeout_calls == []
    assert sock.gettimeout() == 7.0
    assert fake_wait.timeouts == pytest.approx([0.2, 0.1])


def test_recv_exact_waits_for_first_byte_within_deadline(monkeypatch):
    # Data arriving inside the budget is read normally; the wait for
    # the first byte is charged to the same deadline.
    sock = FakeSocket([b"ok"])
    patch_clock(monkeypatch, [0.0, 0.05])
    fake_wait = patch_wait(monkeypatch)

    assert transport.recv_exact(sock, 2, timeout=0.2) == b"ok"
    assert fake_wait.timeouts == pytest.approx([0.15])
    assert sock.timeout_calls == []


def test_recv_exact_times_out_when_readiness_wait_expires(monkeypatch):
    # A peer that sends nothing must not hold the reader indefinitely:
    # the remaining budget is handed to the wait before the first byte
    # and its expiry surfaces as TimeoutError without calling recv().
    sock = FakeSocket([b"a", b"b"])
    patch_clock(monkeypatch, [0.0, 0.2])
    fake_wait = patch_wait(monkeypatch, FakeWaiter(readable=False))

    with pytest.raises(TimeoutError):
        transport.recv_exact(sock, 2, timeout=1.0)

    assert sock.recv_calls == 0
    assert fake_wait.timeouts == pytest.approx([0.8])


def test_recv_bytes_shares_one_deadline_across_header_and_payload(monkeypatch):
    # The header arrives immediately, then the payload trickles. The
    # payload's first byte must not restart the clock: the whole frame has
    # one budget from entry.
    frame = (2).to_bytes(transport.HEADER_SIZE, "big") + b"hi"
    sock = FakeSocket([frame[: transport.HEADER_SIZE], b"h", b"i"])
    patch_clock(monkeypatch, [0.0, 0.0, 0.6, 1.1])
    fake_wait = patch_wait(monkeypatch)

    with pytest.raises(TimeoutError):
        transport.recv_bytes(sock, timeout=1.0)

    assert sock.recv_calls == 2  # header + first payload byte
    assert fake_wait.timeouts == pytest.approx([1.0, 0.4])


def test_recv_bytes_without_timeout_never_waits_for_readiness(monkeypatch):
    frame = (2).to_bytes(transport.HEADER_SIZE, "big") + b"hi"
    sock = FakeSocket([frame])
    fake_wait = patch_wait(monkeypatch)

    assert transport.recv_bytes(sock) == b"hi"
    assert fake_wait.timeouts == []
    assert sock.timeout_calls == []


def test_wait_readable_wakes_when_socket_is_shut_down():
    # stop() shuts the socket down from the GUI thread while the worker
    # may be waiting for the rest of a frame. The wait must return
    # promptly instead of sleeping until the frame deadline expires.
    import socket
    import threading
    import time

    a, b = socket.socketpair()
    result = {}

    def wait():
        start = time.monotonic()
        result["readable"] = transport._wait_readable(a, 5.0)
        result["elapsed"] = time.monotonic() - start

    t = threading.Thread(target=wait, daemon=True)
    try:
        t.start()
        time.sleep(0.1)
        a.shutdown(socket.SHUT_RDWR)
        t.join(timeout=6)
    finally:
        a.close()
        b.close()

    assert not t.is_alive()
    assert result["readable"] is True
    assert result["elapsed"] < 3.0


def test_wait_readable_closed_socket_raises_connection_error(monkeypatch):
    # stop() closing the socket before the wait registers it (fileno
    # -1) must surface as ConnectionError, so callers catching
    # ConnectionError/OSError still run their cleanup - in both the
    # poll() branch and the select() fallback.
    import socket

    a, b = socket.socketpair()
    try:
        a.close()
        with pytest.raises(ConnectionError):
            transport._wait_readable(a, 0.1)
        if hasattr(transport.select, "poll"):
            monkeypatch.delattr(transport.select, "poll")
            with pytest.raises(ConnectionError):
                transport._wait_readable(a, 0.1)
    finally:
        b.close()
