"""Regression tests for issue #22: EncryptedHistory used to re-serialize,
re-encrypt, and rewrite the entire history file on every append (O(n^2)
total). The v2 format appends one framed record per message instead."""

import json
import threading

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


def _record_starts(raw):
    """Offsets of every framed record (genesis first) in a v2 file."""
    starts = []
    offset = len(history.MAGIC) + history.SALT_SIZE
    while offset < len(raw):
        starts.append(offset)
        (length,) = history._LEN.unpack_from(raw, offset)
        offset += history._LEN.size + length
    return starts


def test_tampered_record_length_is_rejected_not_treated_as_torn_tail(tmp_path):
    """Inflating a middle record's length to 0xffffffff must fail header
    authentication on load, not be mistaken for a crash-torn tail (which
    would silently drop that record and everything after it)."""
    h = _load(tmp_path)
    for text in ("one", "two", "three"):
        h.append("bob", "sent", text)
    path = tmp_path / "alice_history.enc"
    raw = bytearray(path.read_bytes())
    entry_two = _record_starts(bytes(raw))[2]
    raw[entry_two : entry_two + history._LEN.size] = history._LEN.pack(0xFFFFFFFF)
    path.write_bytes(bytes(raw))

    with pytest.raises(ValueError):
        _load(tmp_path)


def test_two_writers_do_not_truncate_each_others_records(tmp_path):
    """A and B load the same file; A appends short X, B appends longer Y,
    A appends Z at least as long as Y. Stale cached offsets must not let
    either writer truncate the other's valid records."""
    creator = _load(tmp_path)
    creator.append("bob", "sent", "seed")
    a = _load(tmp_path)
    b = _load(tmp_path)

    a.append("bob", "sent", "x")
    b.append("bob", "sent", "y" * 64)
    a.append("bob", "sent", "z" * 64)

    expected = ["seed", "x", "y" * 64, "z" * 64]
    assert [e["text"] for e in _load(tmp_path).for_peer("bob")] == expected
    # Syncing adopts the other writer's entries into memory too.
    assert [e["text"] for e in a.for_peer("bob")] == expected
    assert [e["text"] for e in b.for_peer("bob")] == ["seed", "x", "y" * 64]


def test_instances_loaded_before_first_write_can_both_append(tmp_path):
    """Two instances may load the same missing file before either writes.
    The loser of the first-write race must adopt the winner's salt/key
    (authenticating the file) instead of failing every append with a
    salt mismatch."""
    a = _load(tmp_path)
    b = _load(tmp_path)

    a.append("bob", "sent", "from a")
    b.append("bob", "sent", "from b")

    # b adopted a's record before appending its own; a's cache only
    # catches up on its next append (same as the other writer tests).
    assert [e["text"] for e in b.for_peer("bob")] == ["from a", "from b"]
    assert [e["text"] for e in _load(tmp_path).for_peer("bob")] == [
        "from a",
        "from b",
    ]


def test_concurrent_writers_on_two_instances_all_land(tmp_path):
    """GUI workers run on separate threads with separate instances;
    concurrent appends must serialize and all survive on disk."""
    creator = _load(tmp_path)
    creator.append("bob", "sent", "seed")
    writers = [_load(tmp_path), _load(tmp_path)]

    def append_many(history_instance, tag):
        for i in range(10):
            history_instance.append("bob", "sent", f"{tag}-{i}")

    threads = [
        threading.Thread(target=append_many, args=(writers[0], "a")),
        threading.Thread(target=append_many, args=(writers[1], "b")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    texts = [e["text"] for e in _load(tmp_path).for_peer("bob")]
    assert sorted(texts) == sorted(
        ["seed"] + [f"a-{i}" for i in range(10)] + [f"b-{i}" for i in range(10)]
    )


def test_append_refuses_to_truncate_corrupt_tail(tmp_path):
    """If another writer's record tail fails authentication, appending
    must raise and leave the file byte-for-byte untouched rather than
    truncating to a stale cached offset."""
    creator = _load(tmp_path)
    creator.append("bob", "sent", "seed")
    a = _load(tmp_path)
    b = _load(tmp_path)
    b.append("bob", "sent", "from b")

    path = tmp_path / "alice_history.enc"
    raw = bytearray(path.read_bytes())
    entry_b = _record_starts(bytes(raw))[-1]
    raw[entry_b : entry_b + history._LEN.size] = history._LEN.pack(0xFFFFFFFF)
    path.write_bytes(bytes(raw))

    with pytest.raises(ValueError):
        a.append("bob", "sent", "from a")
    assert path.read_bytes() == bytes(raw)


def test_v2_file_permissions_are_owner_only(tmp_path):
    h = _load(tmp_path)
    h.append("bob", "sent", "hi")
    h.append("bob", "sent", "hi again")  # append path must not widen perms
    mode = (tmp_path / "alice_history.enc").stat().st_mode & 0o777
    assert mode == 0o600
