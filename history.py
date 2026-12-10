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
    then records of [4-byte BE length][12-byte nonce][ciphertext+tag]
Record 0 is a genesis record encrypting a known sentinel (so a wrong
passphrase fails on load even for an empty history); each following
record is one {ts, peer, direction, text} entry as JSON. Every record's
AAD binds it to the identity name and its sequence number, so records
can't be swapped between identities, reordered, or dropped from the
middle without detection on load. An append writes exactly one new
record (O(1) in the history size) instead of re-encrypting the whole
file. A crash mid-append can leave a partial final record; load ignores
that trailing partial record and the next append truncates it away, so
already-durable entries survive. (Dropping whole trailing records at a
record boundary is inherently undetectable in an append-only log with
no external state - accepted residual risk, documented here rather
than hidden.)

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

import json
import os
import struct
import threading
import time
from pathlib import Path

import crypto_utils as cu

SALT_SIZE = 16
NONCE_SIZE = 12
MAGIC = b"ECHIST02"
GENESIS_PLAINTEXT = b'{"history_format":2}'
_TAG_SIZE = 16  # AES-GCM authentication tag appended to each ciphertext
_LEN = struct.Struct(">I")


class HistoryUnavailable(Exception):
    """Raised when history persistence is requested for an identity with
    no passphrase - there is no secret to derive an encryption key from."""


class EncryptedHistory:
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

    def _aad(self, seq: int) -> bytes:
        return (
            self._identity_name.encode("utf-8")
            + b"\x00"
            + seq.to_bytes(8, "big")
        )

    def _frame(self, seq: int, plaintext: bytes) -> bytes:
        nonce = cu.random_bytes(NONCE_SIZE)
        ciphertext = cu.aes_gcm_encrypt(
            self._key, nonce, plaintext, aad=self._aad(seq)
        )
        return _LEN.pack(NONCE_SIZE + len(ciphertext)) + nonce + ciphertext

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
            return cls(path, name, key, salt, entries=[])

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
            plaintext = cu.aes_gcm_decrypt(key, nonce, ciphertext, aad=name.encode("utf-8"))
        except Exception as e:
            raise ValueError(f"Wrong passphrase or corrupt history file: {e}") from e
        entries = json.loads(plaintext.decode("utf-8"))
        # Legacy blob: readable as-is; first append migrates it to v2.
        return cls(path, name, key, salt, entries=entries)

    @classmethod
    def _load_v2(cls, path: Path, name: str, passphrase: str, raw: bytes) -> "EncryptedHistory":
        header = len(MAGIC) + SALT_SIZE
        if len(raw) < header:
            raise ValueError("History file is corrupt (too short).")
        salt = raw[len(MAGIC) : header]
        key = cu.derive_key_from_passphrase(passphrase, salt)
        # Probe with a throwaway instance so record AADs use the same code
        # path as writing.
        probe = cls(path, name, key, salt)

        def read_record(offset: int):
            """(nonce, ciphertext, next_offset), or None if the record at
            `offset` is incomplete (crash mid-append left a partial tail)."""
            if offset + _LEN.size > len(raw):
                return None
            (length,) = _LEN.unpack_from(raw, offset)
            if length < NONCE_SIZE + _TAG_SIZE:
                raise ValueError("History file is corrupt (bad record length).")
            end = offset + _LEN.size + length
            if end > len(raw):
                return None
            body = offset + _LEN.size
            return raw[body : body + NONCE_SIZE], raw[body + NONCE_SIZE : end], end

        genesis = read_record(header)
        if genesis is None:
            raise ValueError("History file is corrupt (missing genesis record).")
        nonce, ciphertext, offset = genesis
        try:
            sentinel = cu.aes_gcm_decrypt(key, nonce, ciphertext, aad=probe._aad(0))
        except Exception as e:
            raise ValueError(f"Wrong passphrase or corrupt history file: {e}") from e
        if sentinel != GENESIS_PLAINTEXT:
            raise ValueError("History file is corrupt (bad genesis record).")

        entries = []
        seq = 1
        while offset < len(raw):
            record = read_record(offset)
            if record is None:
                break  # partial tail from a crash mid-append; see docstring
            nonce, ciphertext, offset = record
            try:
                plaintext = cu.aes_gcm_decrypt(key, nonce, ciphertext, aad=probe._aad(seq))
            except Exception as e:
                raise ValueError(f"Wrong passphrase or corrupt history file: {e}") from e
            entries.append(json.loads(plaintext.decode("utf-8")))
            seq += 1
        return cls(
            path, name, key, salt, entries=entries,
            on_disk_v2=True, next_seq=seq, valid_end=offset,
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
        the lock keeps a send racing a receive from corrupting the
        in-memory list or interleaving two file writes."""
        with self._lock:
            entry = {"ts": time.time(), "peer": peer_name, "direction": direction, "text": text}
            if self._on_disk_v2 and self._path.exists():
                self._append_record(entry)
            else:
                # First ever write, or a loaded legacy blob: one whole-file
                # v2 write (initial creation / one-time migration).
                self._entries.append(entry)
                try:
                    self._write_all_v2()
                except Exception:
                    self._entries.pop()
                    raise
                return
            self._entries.append(entry)

    def _append_record(self, entry: dict):
        """Append exactly one framed entry record - O(1), existing bytes
        are never rewritten. Caller holds the lock and only records the
        entry in memory after this succeeds."""
        record = self._frame(self._next_seq, json.dumps(entry).encode("utf-8"))
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            if self._valid_end is not None and os.fstat(fd).st_size > self._valid_end:
                os.ftruncate(fd, self._valid_end)  # drop crash-torn partial tail
            view = memoryview(record)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(self._path, 0o600)
        self._next_seq += 1
        self._valid_end = (self._valid_end or 0) + len(record)

    def _write_all_v2(self):
        """Rewrite the whole file in v2 format via temp-file + atomic
        rename. Only used for initial creation and legacy migration -
        steady-state appends go through `_append_record`."""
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
