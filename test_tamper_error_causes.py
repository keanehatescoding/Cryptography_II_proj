"""TamperError must keep the exception it translates as its __cause__."""

import pytest
from cryptography.exceptions import InvalidTag

import padding
from ratchet import ChainDesync
from secure_channel import TamperError
from test_secure_comms import do_handshake, make_pinned_pair


def test_chain_desync_is_chained_onto_tamper_error():
    alice_channel, bob_channel = do_handshake(*make_pinned_pair())
    valid = alice_channel.encrypt(b"legit")

    # Same header flag, but a counter far past the chain's max skip bound.
    forged = valid[:1] + (10**6).to_bytes(8, "big") + valid[9:]
    with pytest.raises(TamperError) as excinfo:
        bob_channel.decrypt(forged)

    assert isinstance(excinfo.value.__cause__, ChainDesync)
    assert bob_channel.decrypt(valid) == b"legit"


def test_invalid_tag_is_chained_onto_tamper_error():
    alice_channel, bob_channel = do_handshake(*make_pinned_pair())
    valid = alice_channel.encrypt(b"legit")

    forged = valid[:-1] + bytes([valid[-1] ^ 0x01])
    with pytest.raises(TamperError) as excinfo:
        bob_channel.decrypt(forged)

    assert isinstance(excinfo.value.__cause__, InvalidTag)
    assert bob_channel.decrypt(valid) == b"legit"


def test_padding_error_is_chained_onto_tamper_error():
    alice_channel, bob_channel = do_handshake(*make_pinned_pair())

    # An unpadded sender yields a frame that authenticates but cannot be
    # unpadded by the receiver.
    alice_channel._pad_messages = False
    unpadded = alice_channel.encrypt(b"x")
    with pytest.raises(TamperError) as excinfo:
        bob_channel.decrypt(unpadded)

    assert isinstance(excinfo.value.__cause__, padding.PaddingError)
    alice_channel._pad_messages = True
    assert bob_channel.decrypt(alice_channel.encrypt(b"legit")) == b"legit"
