"""
history.py
-----------
Optional, opt-in, passphrase-encrypted local chat history for the GUI.

Forward secrecy (ratchet.py, secure_channel.py) guarantees that a leaked
session key can't decrypt past on-the-wire traffic. It says nothing about
a copy of the decrypted PLAINTEXT the application deliberately writes to
disk afterward - that copy is a second, independent target that no amount
of ratchet design protects. So this is opt-in, off by default, and only
available when the local identity has a passphrase: that's the one secret
the user already holds, and there is no honest way to "encrypt" the log
without one - a key stored unencrypted next to its ciphertext isn't real
protection, just a checkbox. With no passphrase, the GUI disables the
feature outright rather than pretending otherwise.

File format (one per local identity, ./gui_keys/{name}_history.enc),
v2 - an append-only sequence of independently encrypted records:
    [8-byte magic "ECHIST02"][16-byte scrypt salt]
    then records of [4-byte BE length][12-byte nonce]
                     [16-byte header tag][ciphertext+tag]
where length covers the nonce, header tag, and ciphertext that follow
it. The header tag is an HMAC, under a key derived from the history
key, over the identity name, sequence number, length, and nonce - so
the framing header is authenticated independently of the body. That
distinguishes a genuine crash-torn final record (authenticated header,
incomplete body: discarded on load, truncated by the next append) from
a tampered length field (header tag fails: the file is corrupt and
load raises rather than silently dropping the records after it).
Record 0 is a genesis record encrypting a known sentinel (so a wrong
passphrase fails on load even for an empty history); each following
record is one {ts, peer, direction, text} entry as JSON. Every record's
AAD binds it to the identity name and its sequence number, so records
can't be swapped between identities, reordered, or dropped from the
middle without detection on load. An append writes exactly one new
record (O(1) in the history size) instead of re-encrypting the whole
file. Multiple EncryptedHistory instances for the same path (e.g. tabs
sharing one identity) coordinate through a shared per-path lock and
reconcile their cached sequence/offset against the file before
appending, so one writer never truncates another's valid records; only
a verified partial tail is ever truncated away. (Dropping whole
trailing records at a record boundary is inherently undetectable in an
append-only log with no external state - accepted residual risk,
documented here rather than hidden.)

Legacy files ([16-byte salt][12-byte nonce][ciphertext+tag] of one JSON
array, same AAD-by-identity-name scheme) still load; the first append
after loading one rewrites it once in v2 format (a one-time O(n)
migration), after which appends are O(1). Before v2, every append
re-serialized and re-encrypted the entire entry list - O(n) work per
message, O(n^2) total - which is what this format fixes (issue #22).

The scrypt derivation runs once, when the file is opened - not on every
append - so a chat session doesn't pay scrypt's deliberately-slow cost
per message. A whole-file rewrite (initial creation / legacy migration)
still uses temp-file-then-atomic-rename; single-record appends use one
O_APPEND write of the framed record. File transfers are not recorded
here, only text messages - see gui.py.
"""

import hashlib
import hmac
import json
import os
import struct
import threading
import time
from pathlib import Path
from typing import ClassVar

try:
    import fcntl
except ImportError:  # non-POSIX: per-path threading lock still applies
    fcntl = None

import crypto_utils as cu

SALT_SIZE = 16
NONCE_SIZE = 12
MAGIC = b"ECHIST02"
GENESIS_PLAINTEXT = b'{"history_format":2}'
_TAG_SIZE = 16  # AES-GCM authentication tag appended to each ciphertext
_HEADER_TAG_SIZE = 16  # truncated HMAC-SHA256 over the framing header
_LEN = struct.Struct(">I")
# Framing header: [length][nonce][header tag]. A record is only treated
# as a crash-torn partial tail without a body authentication failure when
# either fewer than _HEADER_SIZE bytes remain (a fragment no complete
# record header fits in) or these header bytes verify and the body is
# incomplete.
_HEADER_SIZE = _LEN.size + NONCE_SIZE + _HEADER_TAG_SIZE
_MIN_BODY = NONCE_SIZE + _HEADER_TAG_SIZE + _TAG_SIZE


class HistoryUnavailable(Exception):
    """Raised when history persistence is requested for an identity with
    no passphrase - there is no secret to derive an encryption key from."""


class EncryptedHistory:
    # One lock per history file path, shared by every instance in this
    # process. GUI tabs that each hold their own EncryptedHistory for the
    # same identity otherwise append with stale cached sequence numbers
    # and offsets and can truncate each other's records (see append()).
    _path_locks: ClassVar[dict] = {}
    _path_locks_guard = threading.Lock()

    @classmethod
    def _lock_for_path(cls, path: Path) -> threading.RLock:
        key = str(path.resolve())
        with cls._path_locks_guard:
            lock = cls._path_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                cls._path_locks[key] = lock
            return lock

    def __init__(
        self,
        path: Path,
        identity_name: str,
        key: bytes,
        salt: bytes,
        entries=None,
        on_disk_v2: bool = False,
        next_seq: int = 1,
        valid_end=None,
    ):
        self._path = path
        self._identity_name = identity_name
        self._key = key
        self._salt = salt
        # Set only for an instance that loaded a not-yet-created file
        # (see load/_adopt_on_disk_v2): if another instance creates the
        # file first with a different salt, this is what lets us derive
        # and authenticate the on-disk key before adopting it.
        self._passphrase = None
        self._entries = entries if entries is not None else []
        self._lock = threading.Lock()
        # On-disk format state. `_on_disk_v2` is False for a not-yet-created
        # file or a loaded legacy blob (migrated on the first append).
        # `_next_seq` is the sequence number the next entry record gets
        # (genesis is sequence 0). `_valid_end` is the file offset just
        # past the last complete record, so a partial tail left by a crash
        # mid-append can be truncated before appending (see module docstring).
        self._on_disk_v2 = on_disk_v2
        self._next_seq = next_seq
        self._valid_end = valid_end
        # Separate MAC key for record headers, derived from (not equal to)
        # the AES-GCM key, so the length field can be authenticated on
        # its own before it is trusted to locate the record body.
        self._header_key = hmac.new(
            key, b"ECHIST02 record-header tag", hashlib.sha256
        ).digest()

    def _aad(self, seq: int) -> bytes:
        return self._identity_name.encode("utf-8") + b"\x00" + seq.to_bytes(8, "big")

    def _header_tag(self, seq: int, length: int, nonce: bytes) -> bytes:
        msg = self._aad(seq) + b"\x00" + _LEN.pack(length) + nonce
        return hmac.new(self._header_key, msg, hashlib.sha256).digest()[
            :_HEADER_TAG_SIZE
        ]

    def _frame(self, seq: int, plaintext: bytes) -> bytes:
        nonce = cu.random_bytes(NONCE_SIZE)
        ciphertext = cu.aes_gcm_encrypt(self._key, nonce, plaintext, aad=self._aad(seq))
        length = NONCE_SIZE + _HEADER_TAG_SIZE + len(ciphertext)
        return (
            _LEN.pack(length)
            + nonce
            + self._header_tag(seq, length, nonce)
            + ciphertext
        )

    def _parse_record(self, raw: bytes, offset: int, seq: int):
        """Decrypt the record at `offset` for sequence `seq`.

        Returns (plaintext, next_offset), or None if the record is a
        crash-torn partial tail: either fewer than _HEADER_SIZE bytes
        remain (no complete header, hence no complete record, fits), or
        the header tag verifies - authenticating `length` - but the
        body it announces is incomplete. Raises ValueError if a record
        whose header bytes are fully present fails header or body
        authentication: that is tampering/corruption, not a torn write,
        and must not be silently treated as a discardable tail."""
        remaining = len(raw) - offset
        if remaining < _HEADER_SIZE:
            return None
        (length,) = _LEN.unpack_from(raw, offset)
        body = offset + _LEN.size
        nonce = raw[body : body + NONCE_SIZE]
        header_tag = raw[body + NONCE_SIZE : body + NONCE_SIZE + _HEADER_TAG_SIZE]
        expected = self._header_tag(seq, length, nonce)
        if not hmac.compare_digest(header_tag, expected):
            raise ValueError(
                "History file is corrupt (record header authentication failed)."
            )
        if length < _MIN_BODY:
            raise ValueError("History file is corrupt (bad record length).")
        end = body + length
        if end > len(raw):
            return None  # authenticated header, torn body
        ciphertext = raw[body + NONCE_SIZE + _HEADER_TAG_SIZE : end]
        try:
            plaintext = cu.aes_gcm_decrypt(
                self._key, nonce, ciphertext, aad=self._aad(seq)
            )
        except Exception as e:
            raise ValueError(f"Wrong passphrase or corrupt history file: {e}") from e
        return plaintext, end

    @staticmethod
    def _decode_entry(plaintext: bytes, seq: int) -> dict:
        try:
            return json.loads(plaintext.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"History file is corrupt (bad entry {seq}): {e}") from e

    def _parse_v2(self, raw: bytes):
        """Parse a whole v2 file. Returns (entries, next_seq, valid_end),
        where valid_end is the offset just past the last complete record
        (the start of a verified partial tail, or len(raw)). Raises
        ValueError on any corrupt/tampered record."""
        header = len(MAGIC) + SALT_SIZE
        if len(raw) < header:
            raise ValueError("History file is corrupt (too short).")
        if raw[len(MAGIC) : header] != self._salt:
            raise ValueError(
                "History file was created with a different salt; reload it."
            )
        genesis = self._parse_record(raw, header, 0)
        if genesis is None:
            raise ValueError("History file is corrupt (missing genesis record).")
        sentinel, offset = genesis
        if sentinel != GENESIS_PLAINTEXT:
            raise ValueError("History file is corrupt (bad genesis record).")
        entries = []
        seq = 1
        while offset < len(raw):
            record = self._parse_record(raw, offset, seq)
            if record is None:
                break  # verified partial tail; valid_end stays at its start
            plaintext, offset = record
            entries.append(self._decode_entry(plaintext, seq))
            seq += 1
        return entries, seq, offset

    @classmethod
    def load(cls, name: str, directory: str, passphrase: str) -> "EncryptedHistory":
        """Loads and decrypts existing history for `name`, or starts a
        fresh (empty) history if no file exists yet. Raises ValueError on
        a wrong passphrase or a corrupt/tampered file (mirrors
        Identity.load's contract) rather than silently starting an empty
        history, which would look like data loss instead of an
        authentication failure."""
        if not passphrase:
            raise HistoryUnavailable(
                "Chat history requires a passphrase-protected identity."
            )

        path = Path(directory) / f"{name}_history.enc"
        if not path.exists():
            salt = cu.random_bytes(SALT_SIZE)
            key = cu.derive_key_from_passphrase(passphrase, salt)
            instance = cls(path, name, key, salt, entries=[])
            # Kept only until a file appears: another instance opened on
            # the same missing path may create it first with its own salt,
            # and adopting that file needs the passphrase to re-derive its
            # key (see _adopt_on_disk_v2).
            instance._passphrase = passphrase
            return instance

        raw = path.read_bytes()
        if raw.startswith(MAGIC):
            return cls._load_v2(path, name, passphrase, raw)
        if len(raw) < SALT_SIZE + NONCE_SIZE:
            raise ValueError("History file is corrupt (too short).")
        salt = raw[:SALT_SIZE]
        nonce = raw[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
        ciphertext = raw[SALT_SIZE + NONCE_SIZE :]
        key = cu.derive_key_from_passphrase(passphrase, salt)
        try:
            plaintext = cu.aes_gcm_decrypt(
                key, nonce, ciphertext, aad=name.encode("utf-8")
            )
        except Exception as e:
            raise ValueError(f"Wrong passphrase or corrupt history file: {e}") from e
        entries = json.loads(plaintext.decode("utf-8"))
        # Legacy blob: readable as-is; first append migrates it to v2.
        return cls(path, name, key, salt, entries=entries)

    @classmethod
    def _load_v2(
        cls, path: Path, name: str, passphrase: str, raw: bytes
    ) -> "EncryptedHistory":
        header = len(MAGIC) + SALT_SIZE
        if len(raw) < header:
            raise ValueError("History file is corrupt (too short).")
        salt = raw[len(MAGIC) : header]
        key = cu.derive_key_from_passphrase(passphrase, salt)
        # Probe with a throwaway instance so record parsing uses the same
        # code path as writing.
        probe = cls(path, name, key, salt)
        entries, next_seq, valid_end = probe._parse_v2(raw)
        return cls(
            path,
            name,
            key,
            salt,
            entries=entries,
            on_disk_v2=True,
            next_seq=next_seq,
            valid_end=valid_end,
        )

    def for_peer(self, peer_name: str) -> list:
        """Entries exchanged with `peer_name`, oldest first."""
        with self._lock:
            return [e for e in self._entries if e["peer"] == peer_name]

    def append(self, peer_name: str, direction: str, text: str):
        """`direction` is "sent" or "received". Persists immediately -
        history that's only written on a clean exit would lose everything
        from a crash or a killed process. Callable from either the GUI
        thread (outbound sends) or the worker thread (inbound messages);
        the per-instance lock keeps a send racing a receive on this
        instance from corrupting the in-memory list, and the shared
        per-path lock (plus on-disk reconciliation in `_append_record`)
        keeps separate instances for the same file - e.g. two tabs
        sharing one identity - from interleaving writes or truncating
        each other's records with stale cached offsets."""
        with self._lock:
            entry = {
                "ts": time.time(),
                "peer": peer_name,
                "direction": direction,
                "text": text,
            }
            with type(self)._lock_for_path(self._path):
                if not self._on_disk_v2:
                    # Another instance may have created/migrated the v2
                    # file since this one loaded a missing/legacy file.
                    # Adopt its on-disk state instead of overwriting it
                    # with our stale entries via a whole-file rewrite.
                    self._adopt_on_disk_v2()
                if self._on_disk_v2 and self._path.exists():
                    self._append_record(entry)
                    self._entries.append(entry)
                    return
                # First ever write, or a loaded legacy blob: one whole-file
                # v2 write (initial creation / one-time migration).
                self._entries.append(entry)
                try:
                    self._write_all_v2()
                except Exception:
                    self._entries.pop()
                    raise

    def _adopt_on_disk_v2(self):
        """If the file on disk is now v2 (created/migrated by another
        writer since this instance loaded), parse it and adopt its
        entries/sequence/offset as our own. If it was created with a
        different salt than ours (another instance won the first-write
        race for a then-missing file), re-derive the on-disk key from
        the remembered passphrase and authenticate the file before
        adopting it. Raises ValueError if it cannot be authenticated -
        a wrong passphrase or corrupt file is never overwritten."""
        try:
            raw = self._path.read_bytes()
        except FileNotFoundError:
            return
        if not raw.startswith(MAGIC):
            return
        header = len(MAGIC) + SALT_SIZE
        if len(raw) < header:
            raise ValueError("History file is corrupt (too short).")
        salt = raw[len(MAGIC) : header]
        if salt != self._salt and self._passphrase is not None:
            key = cu.derive_key_from_passphrase(self._passphrase, salt)
            probe = type(self)(self._path, self._identity_name, key, salt)
            entries, next_seq, valid_end = probe._parse_v2(raw)
            self._salt = salt
            self._key = key
            self._header_key = probe._header_key
        else:
            entries, next_seq, valid_end = self._parse_v2(raw)
        self._passphrase = None
        self._entries = list(entries)
        self._next_seq = next_seq
        self._valid_end = valid_end
        self._on_disk_v2 = True

    @staticmethod
    def _read_at(fd: int, offset: int, length: int) -> bytes:
        chunks = []
        while length > 0:
            if hasattr(os, "pread"):
                chunk = os.pread(fd, length, offset)
            else:  # non-POSIX fallback; O_APPEND writes ignore the offset
                os.lseek(fd, offset, os.SEEK_SET)
                chunk = os.read(fd, length)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
            length -= len(chunk)
        return b"".join(chunks)

    def _sync_from_fd(self, fd: int, size: int):
        """Reconcile cached (entries, _next_seq, _valid_end) with the
        file behind `fd`, which another writer may have appended to
        since this instance loaded/last appended. Parses into locals
        first and only commits on success, so a corrupt tail raises
        ValueError with this instance's state (and the file) untouched.
        A verified partial tail is reported via _valid_end pointing at
        its start, never silently swallowed past valid records."""
        if self._valid_end is not None and 0 < self._valid_end < size:
            base = self._valid_end
            tail = self._read_at(fd, base, size - base)
            offset = 0
            seq = self._next_seq
            extra = []
            while offset < len(tail):
                record = self._parse_record(tail, offset, seq)
                if record is None:
                    break  # verified partial tail from another writer
                plaintext, offset = record
                extra.append(self._decode_entry(plaintext, seq))
                seq += 1
            # Parsing succeeded: extend in place instead of copying the
            # whole cache (keeps alternating appends from being O(n^2)).
            self._entries.extend(extra)
            self._next_seq = seq
            self._valid_end = base + offset
            return
        raw = self._read_at(fd, 0, size)
        if not raw.startswith(MAGIC):
            raise ValueError(
                "History file changed format on disk; reload it before appending."
            )
        entries, next_seq, valid_end = self._parse_v2(raw)
        self._entries = list(entries)
        self._next_seq = next_seq
        self._valid_end = valid_end

    def _append_record(self, entry: dict):
        """Append exactly one framed entry record - O(1) when this
        instance is the only writer, existing bytes are never rewritten.
        Caller holds the instance lock and the per-path lock; records
        the entry in memory only after this succeeds. Before writing,
        the cached sequence/offset are reconciled against the actual
        file (which another writer may have grown), and bytes past the
        reconciled _valid_end are truncated only when reconciliation
        verified them as a partial tail - another writer's complete
        records are adopted, never cut."""
        with type(self)._lock_for_path(self._path):
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                size = os.fstat(fd).st_size
                if self._valid_end is None or size != self._valid_end:
                    self._sync_from_fd(fd, size)
                    size = os.fstat(fd).st_size
                if self._valid_end is None:  # unreachable after a sync
                    raise ValueError("History file is corrupt (no valid end).")
                record = self._frame(self._next_seq, json.dumps(entry).encode("utf-8"))
                if size > self._valid_end:
                    # _sync_from_fd succeeded, so everything past
                    # _valid_end is a verified partial tail.
                    os.ftruncate(fd, self._valid_end)
                    size = self._valid_end
                elif size < self._valid_end:
                    raise ValueError("History file shrank unexpectedly; reload it.")
                view = memoryview(record)
                while view:
                    view = view[os.write(fd, view) :]
                os.fsync(fd)
                appended_end = size + len(record)
            finally:
                os.close(fd)
            os.chmod(self._path, 0o600)
            self._next_seq += 1
            self._valid_end = appended_end

    def _write_all_v2(self):
        """Rewrite the whole file in v2 format via temp-file + atomic
        rename. Only used for initial creation and legacy migration -
        steady-state appends go through `_append_record`. Runs under
        the shared per-path lock so concurrent instances cannot race
        the shared temp name or rename over each other's rewrite."""
        with type(self)._lock_for_path(self._path):
            payload = bytearray(MAGIC + self._salt)
            payload += self._frame(0, GENESIS_PLAINTEXT)
            for seq, entry in enumerate(self._entries, start=1):
                payload += self._frame(seq, json.dumps(entry).encode("utf-8"))
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self._path.with_name(self._path.name + ".tmp")
            tmp_path.unlink(missing_ok=True)
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                f = os.fdopen(fd, "wb")
                fd = -1  # ownership transfers to the file object on success
                with f:
                    f.write(bytes(payload))
                    f.flush()
                    os.fsync(f.fileno())
            finally:
                if fd != -1:
                    os.close(fd)
            os.replace(tmp_path, self._path)
            os.chmod(self._path, 0o600)
            self._on_disk_v2 = True
            self._next_seq = len(self._entries) + 1
            self._valid_end = len(payload)

    # Backwards-compatible alias: whole-file rewrite is now v2-only.
    def _save(self):
        self._write_all_v2()
