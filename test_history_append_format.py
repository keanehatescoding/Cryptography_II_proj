"""Regression tests for issue #22: EncryptedHistory used to re-serialize,
re-encrypt, and rewrite the entire history file on every append (O(n^2)
total). The v2 format appends one framed record per message instead."""

import json

import pytest

import crypto_utils as cu
import history


def _load(tmp_path, name="alice", passphrase="hunter2"):
    return history.EncryptedHistory.load(name, str(tmp_path), passphrase=passphrase)


def test_append_does_not_rewrite_existing_bytes(tmp_path):
    """The core #22 regression check: after the first append creates the
    file, a second append must leave every existing byte untouched (only
    grow the file by the new record) rather than replacing the file."""
    h = _load(tmp_path)
    h.append("bob", "sent", "first message")
    path = tmp_path / "alice_history.enc"
    before = path.read_bytes()

    h.append("bob", "received", "second message")

    after = path.read_bytes()
    assert after.startswith(before)
    assert len(after) > len(before)
    # Growth is one small record, not a re-encryption of the whole history.
    assert len(after) - len(before) < len(before)

    reloaded = _load(tmp_path)
    assert [e["text"] for e in reloaded.for_peer("bob")] == [
        "first message",
        "second message",
    ]


def _write_legacy_file(tmp_path, name="alice", passphrase="hunter2", entries=None):
    """Craft a pre-v2 file exactly as the old code wrote it:
    [16-byte salt][12-byte nonce][AES-GCM of the whole JSON array]."""
    salt = cu.random_bytes(history.SALT_SIZE)
    key = cu.derive_key_from_passphrase(passphrase, salt)
    nonce = cu.random_bytes(history.NONCE_SIZE)
    plaintext = json.dumps(entries or []).encode("utf-8")
    ciphertext = cu.aes_gcm_encrypt(key, nonce, plaintext, aad=name.encode("utf-8"))
    (tmp_path / f"{name}_history.enc").write_bytes(salt + nonce + ciphertext)


def test_legacy_whole_blob_file_loads_and_migrates_on_first_append(tmp_path):
    legacy_entries = [
        {"ts": 1.0, "peer": "bob", "direction": "sent", "text": "old one"},
        {"ts": 2.0, "peer": "bob", "direction": "received", "text": "old two"},
    ]
    _write_legacy_file(tmp_path, entries=legacy_entries)

    h = _load(tmp_path)
    assert [e["text"] for e in h.for_peer("bob")] == ["old one", "old two"]

    h.append("bob", "sent", "new three")  # triggers one-time v2 migration
    raw = (tmp_path / "alice_history.enc").read_bytes()
    assert raw.startswith(history.MAGIC)

    migrated = (tmp_path / "alice_history.enc").read_bytes()
    h.append("bob", "received", "new four")  # now a plain O(1) append
    assert (tmp_path / "alice_history.enc").read_bytes().startswith(migrated)

    reloaded = _load(tmp_path)
    assert [e["text"] for e in reloaded.for_peer("bob")] == [
        "old one",
        "old two",
        "new three",
        "new four",
    ]


def test_legacy_wrong_passphrase_still_rejected(tmp_path):
    _write_legacy_file(
        tmp_path,
        entries=[{"ts": 1.0, "peer": "bob", "direction": "sent", "text": "hi"}],
    )
    with pytest.raises(ValueError):
        _load(tmp_path, passphrase="wrong-guess")


def test_crash_torn_final_record_is_discarded_and_later_appends_work(tmp_path):
    """A crash mid-append can leave a partial final record. Load must keep
    the durable entries and ignore the torn tail (not reject the whole
    history), and the next append must truncate the tail away."""
    h = _load(tmp_path)
    h.append("bob", "sent", "durable")
    h.append("bob", "sent", "about to be torn")
    path = tmp_path / "alice_history.enc"
    raw = path.read_bytes()
    path.write_bytes(raw[:-5])  # tear the last record mid-frame

    reloaded = _load(tmp_path)
    assert [e["text"] for e in reloaded.for_peer("bob")] == ["durable"]

    reloaded.append("bob", "sent", "after crash")
    entries = _load(tmp_path).for_peer("bob")
    assert [e["text"] for e in entries] == ["durable", "after crash"]


def test_tampered_middle_record_is_rejected(tmp_path):
    """Sequence-bound AAD: deleting a middle record must be detected, not
    silently renumber the survivors."""
    h = _load(tmp_path)
    for text in ("one", "two", "three"):
        h.append("bob", "sent", text)
    path = tmp_path / "alice_history.enc"
    raw = bytearray(path.read_bytes())
    # Flip a byte in the first entry record (past magic+salt+genesis),
    # not at the tail - a tail flip could look like crash damage, this
    # cannot.
    raw[len(history.MAGIC) + history.SALT_SIZE + 70] ^= 0xFF
    path.write_bytes(bytes(raw))

    with pytest.raises(ValueError):
        _load(tmp_path)


def test_v2_file_permissions_are_owner_only(tmp_path):
    h = _load(tmp_path)
    h.append("bob", "sent", "hi")
    h.append("bob", "sent", "hi again")  # append path must not widen perms
    mode = (tmp_path / "alice_history.enc").stat().st_mode & 0o777
    assert mode == 0o600
