"""
transport.py
------------
TCP is a byte stream, not a message stream - so we need length-prefixed
framing to know where one message ends and the next begins. This module
has nothing to do with cryptography; it's plumbing so handshake.py and
secure_channel.py can stay transport-agnostic and easily unit-testable
without a real socket.

Because the length prefix and payload both come straight off the wire
from a peer that hasn't been authenticated yet (this runs *before* the
handshake completes), this module treats both as hostile input:
  - the length prefix is bounded by MAX_FRAME_SIZE, so a peer can't claim
    a multi-gigabyte frame and force us to allocate a huge buffer before
    we've verified anything about them (a cheap CPU/memory-exhaustion DoS
    otherwise);
  - JSON decoding failures are caught and turned into a specific
    FrameError rather than letting a raw json.JSONDecodeError propagate
    out of this module.
"""

import json
import select
import struct
import time

from audit_log import EventCode, security_logger

HEADER_FMT = "!I"  # 4-byte unsigned big-endian length prefix
HEADER_SIZE = struct.calcsize(HEADER_FMT)

# Generous enough for any real handshake/channel message (which are all
# small, fixed-shape JSON objects), but small enough that even an attacker
# who can claim any 32-bit length can't force multi-gigabyte allocations.
MAX_FRAME_SIZE = 1 * 1024 * 1024  # 1 MiB


class FrameError(Exception):
    """Raised for malformed or oversized frames from an untrusted peer."""


def send_bytes(sock, data: bytes):
    if len(data) > MAX_FRAME_SIZE:
        # This would be a local bug (we're constructing an oversized
        # message ourselves), not a hostile peer - fail loudly rather
        # than silently truncating or sending a frame the receiver will
        # reject anyway.
        raise FrameError(
            f"Refusing to send frame of {len(data)} bytes "
            f"(exceeds MAX_FRAME_SIZE={MAX_FRAME_SIZE})."
        )
    sock.sendall(struct.pack(HEADER_FMT, len(data)) + data)


def _wait_readable(sock, timeout: float) -> bool:
    """Wait up to `timeout` seconds for `sock` to become readable.

    Uses a readiness wait instead of sock.settimeout() on purpose: a
    socket's timeout is shared with any concurrent sendall() on the same
    socket (the GUI sends file chunks from another thread while a receive
    is in flight), so changing it mid-send could truncate a frame under
    backpressure. Waiting is read-local and allocates no descriptor:
    poll() (where available) has no FD_SETSIZE cap, with select() as the
    portable fallback. Both wake as soon as another thread shuts the
    socket down, unlike an epoll-based selector, whose registration is
    dropped when the socket is closed and can then sleep until the
    deadline.

    A socket closed by another thread (stop()) has fileno -1, so
    register()/select() raise ValueError instead of the OSError recv()
    used to raise. Convert that to ConnectionError so callers' existing
    ConnectionError/OSError cleanup still runs.
    """
    try:
        if hasattr(select, "poll"):
            poller = select.poll()
            poller.register(sock, select.POLLIN)
            return bool(poller.poll(timeout * 1000))
        readable, _, _ = select.select([sock], [], [], timeout)
        return bool(readable)
    except (ValueError, OSError) as e:
        raise ConnectionError(
            f"Socket closed while waiting to read: {e}"
        ) from e


def _recv_exact(
    sock, n: int, deadline: float | None, timeout: float | None
) -> tuple[bytes, float | None]:
    """Read exactly `n` bytes, honoring an absolute monotonic deadline.

    Returns `(data, deadline)`. If no deadline is given but `timeout`
    is, the deadline starts now - so the wait for the first byte is
    bounded too, and an idle peer cannot hold the reader indefinitely.
    Passing a deadline in from a previous call charges both reads to
    the same budget, which is what recv_bytes uses to bound a header
    and its payload together.
    """
    if deadline is None and timeout is not None:
        deadline = time.monotonic() + timeout
    buf = b""
    while len(buf) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not _wait_readable(sock, remaining):
                raise TimeoutError(
                    f"Timed out after {timeout}s reading {n} bytes "
                    f"({len(buf)} received)."
                )
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed while reading.")
        buf += chunk
    return buf, deadline


def recv_exact(sock, n: int, timeout: float | None = None) -> bytes:
    """Read exactly `n` bytes, optionally with a deadline.

    `timeout` bounds the WHOLE read, not each recv() call: without that, a
    peer trickling one byte at a time keeps resetting a per-call socket
    timeout and can hold the reader forever (slowloris-style). The clock
    starts on entry, before the first byte, so a peer that sends nothing
    is bounded too. Waiting is read-local, so a concurrent sender's
    socket timeout is never modified.
    """
    data, _ = _recv_exact(sock, n, None, timeout)
    return data


def recv_bytes(sock, timeout: float | None = None) -> bytes:
    header, deadline = _recv_exact(sock, HEADER_SIZE, None, timeout)
    (length,) = struct.unpack(HEADER_FMT, header)
    if length > MAX_FRAME_SIZE:
        security_logger.security(
            EventCode.FRAME_OVERSIZE_REJECTED,
            "peer claimed an oversized frame length",
            claimed_length=length,
            max_frame_size=MAX_FRAME_SIZE,
        )
        raise FrameError(
            f"Peer claimed a frame of {length} bytes, exceeding "
            f"MAX_FRAME_SIZE={MAX_FRAME_SIZE}; refusing to read it "
            f"(possible memory-exhaustion attempt)."
        )
    payload, _ = _recv_exact(sock, length, deadline, timeout)
    return payload


def send_json(sock, obj: dict):
    send_bytes(sock, json.dumps(obj).encode("utf-8"))


def recv_json(sock, timeout: float | None = None) -> dict:
    raw = recv_bytes(sock, timeout=timeout)
    try:
        return json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        security_logger.security(
            EventCode.FRAME_MALFORMED,
            "received frame that is not valid UTF-8 JSON",
            detail=str(e),
            frame_length=len(raw),
        )
        raise FrameError(f"Received malformed (non-JSON) frame: {e}") from e
