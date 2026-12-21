"""
secure_channel.py
------------------
Post-handshake encrypted channel combining four layers:

  1. Symmetric ratchet (ratchet.py) - a fresh AES-256-GCM key per
     message, giving forward secrecy within an "epoch".
  2. DH ratchet (ratchet.py: dh_ratchet_step) - periodic re-keying via a
     brand new Diffie-Hellman exchange, giving post-compromise healing:
     a state compromise only exposes traffic up to the next rekey.
  3. Length padding (padding.py) - plaintext is padded to a fixed size
     bucket before encryption, so ciphertext length reveals only a
     size range, not the exact message length.
  4. Sliding-window anti-replay filter - tolerates reordering, rejects
     true duplicates and anything older than the window.

Wire format per message:
    [1-byte flag] [32-byte new ratchet pubkey, only if flag==1]
    [8-byte counter] [AES-GCM ciphertext(padded plaintext)+tag]
The bracketed flag/pubkey/counter together form the AAD, so tampering
with whether a rekey announcement is present (e.g. stripping it, or
splicing one onto an unrelated message) is caught by GCM authentication
just like tampering with the counter already was.

Epoch rekeying is reactive first, with count/time as a fallback:

  - REACTIVE (primary): the moment a party accepts a message announcing
    a new peer ratchet pubkey (a receive-side DH step just committed,
    _commit_receive_ratchet_step), it owes the peer a reply in kind -
    _send_ratchet_owed is set, and the NEXT message it sends performs
    its own DH ratchet step before encrypting, using that same new peer
    pubkey. This is Signal's actual steady-state trigger ("ratchet when
    replying to a new key you haven't used yet"); the one difference
    from Signal is the bootstrap: X3DH leaves their initiator with no
    sending chain at all, forcing a ratchet on message 1 by necessity,
    whereas this system's handshake (handshake.py: _derive_channel)
    hands BOTH sides a full, symmetric send+receive chain pair up front
    - so epoch 0 needs no ratchet from either side, and the reactive
    chain only starts once something (originally: the count/time
    fallback below) performs the first step.
  - COUNT/TIME (fallback): every REKEY_INTERVAL messages sent, or every
    REKEY_INTERVAL_SECONDS of wall-clock time since the last rekey,
    whichever comes first. This is what actually kicks off ratcheting
    from the symmetric epoch-0 state, and it's also what keeps a
    ONE-SIDED conversation (a party that only ever sends and never
    receives a reply) from healing forever: with nothing incoming,
    there's nothing to react to, so pure reactive triggering alone
    would never close that party's post-compromise-healing window - the
    same gap a purely-periodic design already had for a low-traffic
    session, just for a different traffic pattern. Vanilla Double
    Ratchet has no such fallback and shares this same one-sided gap;
    keeping count/time as a backstop here means BOTH bidirectional
    conversations (healed every round-trip, tighter than a fixed
    schedule) AND one-sided ones (healed within REKEY_INTERVAL messages
    or REKEY_INTERVAL_SECONDS, same guarantee as before) are covered.

Either way, the peer detects a new ratchet public key attached to an
incoming message and performs the matching DH step to derive a new
receiving chain - see ratchet.py for the full DH ratchet mechanics.

Because both a send-triggered and a receive-triggered DH step can
introduce a new chain at any wire counter, receiving chains are kept in
a dict keyed by the wire counter at which that chain started, so an
incoming counter can be mapped back to "which chain (and which local
step within it) produced this message's key". Only a bounded number of
recent chains are retained (MAX_RETAINED_CHAINS) - a message so delayed
that its chain has already been pruned will fail to decrypt with a
clear error rather than silently succeeding or crashing; this is a
deliberate, documented trade-off of bounded memory over perfect
reliability for extremely late delivery across a rekey boundary.
"""

import time

from cryptography.exceptions import InvalidTag

import crypto_utils as cu
import padding
from audit_log import EventCode, security_logger
from ratchet import ChainDesync, ReceivingChain, SendingChain, dh_ratchet_step


class ReplayError(Exception):
    pass


class TamperError(Exception):
    pass


class _PendingReceiveRatchet:
    """A candidate receive-side DH ratchet step that has been computed
    but not yet applied to the channel's state. Kept separate from the
    live SecureChannel fields so that an incoming message can be fully
    authenticated *before* any of this is committed - see decrypt()."""

    __slots__ = ("root_key", "chain", "peer_pub_bytes")

    def __init__(self, root_key: bytes, chain: ReceivingChain, peer_pub_bytes: bytes):
        self.root_key = root_key
        self.chain = chain
        self.peer_pub_bytes = peer_pub_bytes


class SecureChannel:
    DEFAULT_WINDOW_SIZE = 1024
    DEFAULT_REKEY_INTERVAL = 20
    DEFAULT_REKEY_INTERVAL_SECONDS = 300.0  # 5 minutes
    MAX_RETAINED_CHAINS = 3

    FLAG_NO_REKEY = 0
    FLAG_REKEY = 1

    def __init__(
        self,
        send_key: bytes,
        recv_key: bytes,
        root_key: bytes,
        my_ratchet_priv,
        peer_ratchet_pub_bytes: bytes,
        window_size: int = DEFAULT_WINDOW_SIZE,
        rekey_interval: int = DEFAULT_REKEY_INTERVAL,
        rekey_interval_seconds: float = DEFAULT_REKEY_INTERVAL_SECONDS,
        pad_messages: bool = True,
    ):
        # send_key / recv_key are the INITIAL chain keys handed off by
        # the handshake (bootstrapped from the handshake's own ephemeral
        # X25519 exchange, so no extra wire messages are needed to start
        # the DH ratchet - see handshake.py's _derive_channel).
        self._sending_chain = SendingChain(send_key)
        self._recv_chains = {0: ReceivingChain(recv_key)}

        self._root_key = root_key
        self._my_ratchet_priv = my_ratchet_priv
        self._my_ratchet_pub_bytes = cu.x25519_public_bytes(
            my_ratchet_priv.public_key()
        )
        self._peer_ratchet_pub_bytes = peer_ratchet_pub_bytes

        self._rekey_interval = rekey_interval
        self._rekey_interval_seconds = rekey_interval_seconds
        self._messages_since_rekey = 0
        self._last_rekey_time = time.monotonic()
        self._pad_messages = pad_messages
        # Set whenever a receive-side ratchet step commits (i.e. the peer
        # announced a ratchet public key we hadn't used yet) and cleared
        # by the next send-side ratchet step, whatever triggers it. Lets
        # encrypt() ratchet reactively - see its docstring and the module
        # docstring for why. False at construction: epoch 0's state is
        # symmetric (both sides derive it from the same handshake), so
        # neither side owes the other a reactive step yet.
        self._send_ratchet_owed = False

        self._send_counter = 0
        self._window_size = window_size
        self._window_mask = (1 << window_size) - 1
        # bit i of _recv_bitmap == "counter (_highest_recv_counter - i) has
        # been seen". -1 means no messages received yet.
        self._highest_recv_counter = -1
        self._recv_bitmap = 0

    # -- sending ------------------------------------------------------

    def encrypt(self, plaintext: bytes) -> bytes:
        elapsed = time.monotonic() - self._last_rekey_time
        count_due = self._messages_since_rekey >= self._rekey_interval
        time_due = elapsed >= self._rekey_interval_seconds
        # Reactive trigger takes priority: if the peer has announced a
        # ratchet public key we haven't replied with a fresh one of our
        # own for yet, catch up on THIS send rather than waiting for the
        # count/time schedule - see the module docstring for why this is
        # both possible and worth doing here. count/time stay as the
        # fallback for a one-sided conversation (a party that only ever
        # sends, never receives, has nothing to react to and would
        # otherwise never heal - the same gap the time trigger already
        # covers for a low-traffic session).
        if self._send_ratchet_owed or count_due or time_due:
            reason = (
                "reactive"
                if self._send_ratchet_owed
                else ("count" if count_due else "time")
            )
            self._perform_send_ratchet_step(reason=reason, elapsed=elapsed)
            header = bytes([self.FLAG_REKEY]) + self._my_ratchet_pub_bytes
        else:
            header = bytes([self.FLAG_NO_REKEY])

        counter = self._send_counter
        self._send_counter += 1
        self._messages_since_rekey += 1

        _, message_key = self._sending_chain.next()
        nonce = cu.counter_to_nonce(counter)
        aad = header + counter.to_bytes(8, "big")
        payload = padding.pad(plaintext) if self._pad_messages else plaintext
        ciphertext = cu.aes_gcm_encrypt(message_key, nonce, payload, aad)
        return aad + ciphertext

    def _perform_send_ratchet_step(self, reason: str = "count", elapsed: float = 0.0):
        new_priv, new_pub = cu.generate_x25519_keypair()
        peer_pub_obj = cu.x25519_public_from_bytes(self._peer_ratchet_pub_bytes)
        dh_output = cu.derive_shared_secret(new_priv, peer_pub_obj)
        self._root_key, new_chain_key = dh_ratchet_step(self._root_key, dh_output)

        self._sending_chain = SendingChain(new_chain_key)
        self._my_ratchet_priv = new_priv
        self._my_ratchet_pub_bytes = cu.x25519_public_bytes(new_pub)
        self._messages_since_rekey = 0
        self._last_rekey_time = time.monotonic()
        # Whatever triggered this step, it used the peer's latest known
        # ratchet pubkey (_peer_ratchet_pub_bytes, kept current by
        # _commit_receive_ratchet_step) - so any reactive debt is repaid
        # regardless of why we ratcheted.
        self._send_ratchet_owed = False
        security_logger.security(
            EventCode.REKEY_PERFORMED,
            "sending-side DH ratchet step performed",
            direction="send",
            at_counter=self._send_counter,
            reason=reason,
            seconds_since_last_rekey=round(elapsed, 1),
        )

    # -- receiving ------------------------------------------------------

    def decrypt(self, framed: bytes) -> bytes:
        if len(framed) < 9:
            raise TamperError("Frame too short to contain a valid header.")

        flag = framed[0]
        offset = 1
        new_peer_pub_bytes = None
        if flag == self.FLAG_REKEY:
            if len(framed) < 1 + 32 + 8:
                raise TamperError("Frame too short for an attached ratchet key.")
            new_peer_pub_bytes = framed[offset : offset + 32]
            offset += 32
        elif flag != self.FLAG_NO_REKEY:
            raise TamperError(f"Invalid ratchet header flag: {flag}.")

        counter = int.from_bytes(framed[offset : offset + 8], "big")
        header_len = offset + 8
        aad = framed[:header_len]
        ciphertext = framed[header_len:]

        # Check freshness BEFORE spending CPU on ratchet stepping or
        # authentication, and before mutating any state - a forged
        # packet with a stale or duplicate counter should be rejected
        # cheaply, and a forged packet with a fresh-looking counter must
        # not be allowed to "burn" that counter (which could let an
        # attacker pre-empt and block a legitimate future message).
        self._check_freshness(counter)

        # If this message announces a new ratchet public key, compute
        # what the resulting root key / receiving chain *would* be, but
        # do NOT touch self._root_key, self._recv_chains, or
        # self._peer_ratchet_pub_bytes yet. The header (flag + pubkey +
        # counter) is authenticated data, not authenticated on its own -
        # until the GCM tag below actually verifies, new_peer_pub_bytes
        # could be attacker-supplied. Applying a DH ratchet step from
        # unauthenticated input would let anyone who can inject a single
        # packet corrupt the root key, evict legitimate old receiving
        # chains via pruning, and clobber _peer_ratchet_pub_bytes - all
        # without ever producing a valid tag. So the candidate step is
        # only committed after decryption succeeds, at the bottom of
        # this method.
        pending_rekey = None
        if (
            new_peer_pub_bytes is not None
            and new_peer_pub_bytes != self._peer_ratchet_pub_bytes
        ):
            pending_rekey = self._compute_receive_ratchet_step(new_peer_pub_bytes)
            chain = pending_rekey.chain
            local_counter = 0  # a rekeyed chain always starts at this counter
        else:
            chain_start = max(k for k in self._recv_chains if k <= counter)
            chain = self._recv_chains[chain_start]
            local_counter = counter - chain_start

        # key_for() mutates the chain (steps it forward, pops a cached
        # skipped key) *before* the GCM tag is checked below, and for
        # the non-rekey path `chain` is the LIVE chain, not a disposable
        # pending one like above. Without rollback, a forged frame
        # naming a future (or cached-skipped) counter would burn that
        # counter's message key even though its tag fails - the
        # legitimate message at that counter could then never decrypt.
        # Snapshot first and restore on every failure path, so an
        # unauthenticated frame leaves no trace on the chain at all;
        # the chain advance is only committed (by not restoring) once
        # authentication succeeds, at the bottom of this method.
        chain_snapshot = chain._snapshot()
        try:
            message_key = chain.key_for(local_counter)
        except ChainDesync as e:
            chain._restore(chain_snapshot)
            security_logger.security(
                EventCode.CHAIN_DESYNC,
                "receiving chain desynchronized",
                counter=counter,
                detail=str(e),
            )
            raise TamperError(str(e)) from e

        nonce = cu.counter_to_nonce(counter)
        try:
            payload = cu.aes_gcm_decrypt(message_key, nonce, ciphertext, aad)
        except InvalidTag as e:
            chain._restore(chain_snapshot)
            security_logger.security(
                EventCode.TAMPER_DETECTED,
                "GCM authentication tag mismatch",
                counter=counter,
            )
            raise TamperError(
                "GCM authentication tag mismatch - ciphertext was tampered "
                "with, corrupted, or encrypted under the wrong key."
            ) from e

        try:
            plaintext = padding.unpad(payload) if self._pad_messages else payload
        except padding.PaddingError as e:
            chain._restore(chain_snapshot)
            security_logger.security(
                EventCode.TAMPER_DETECTED,
                "invalid padding after decryption",
                counter=counter,
                detail=str(e),
            )
            raise TamperError(f"Invalid padding after decryption: {e}") from e

        # Authentication succeeded - now, and only now, is it safe to
        # commit the ratchet step (if any) and record the counter as
        # seen.
        if pending_rekey is not None:
            self._commit_receive_ratchet_step(pending_rekey, counter)
        self._mark_seen(counter)
        return plaintext

    def _compute_receive_ratchet_step(
        self, new_peer_pub_bytes: bytes
    ) -> _PendingReceiveRatchet:
        """Derive the candidate root key and receiving chain for an
        incoming DH ratchet announcement, without mutating any channel
        state. Safe to call speculatively on unauthenticated input,
        since nothing here is written back to self."""
        peer_pub_obj = cu.x25519_public_from_bytes(new_peer_pub_bytes)
        dh_output = cu.derive_shared_secret(self._my_ratchet_priv, peer_pub_obj)
        candidate_root_key, new_chain_key = dh_ratchet_step(self._root_key, dh_output)
        return _PendingReceiveRatchet(
            root_key=candidate_root_key,
            chain=ReceivingChain(new_chain_key),
            peer_pub_bytes=new_peer_pub_bytes,
        )

    def _commit_receive_ratchet_step(
        self, pending: _PendingReceiveRatchet, start_counter: int
    ):
        """Apply a previously-computed candidate ratchet step. Must only
        be called after the message that announced it has passed GCM
        authentication (see decrypt()), so an attacker who cannot
        produce a valid tag can never influence root key, receiving
        chains, or the pinned peer ratchet public key."""
        self._root_key = pending.root_key
        self._recv_chains[start_counter] = pending.chain
        self._peer_ratchet_pub_bytes = pending.peer_pub_bytes
        self._prune_old_recv_chains()
        # The peer just announced a ratchet pubkey we haven't replied
        # with a fresh one of our own for yet - our next send should
        # ratchet reactively rather than waiting for the count/time
        # schedule (see encrypt()).
        self._send_ratchet_owed = True
        security_logger.security(
            EventCode.REKEY_PERFORMED,
            "receiving-side DH ratchet step performed",
            direction="recv",
            at_counter=start_counter,
        )

    def _prune_old_recv_chains(self):
        excess = len(self._recv_chains) - self.MAX_RETAINED_CHAINS
        if excess > 0:
            for key in sorted(self._recv_chains)[:excess]:
                del self._recv_chains[key]

    # -- replay window ------------------------------------------------------

    def _check_freshness(self, counter: int):
        if counter > self._highest_recv_counter:
            return  # newer than anything seen so far - always fresh
        distance = self._highest_recv_counter - counter
        if distance >= self._window_size:
            security_logger.security(
                EventCode.REPLAY_REJECTED,
                "counter older than replay window",
                counter=counter,
                highest_seen=self._highest_recv_counter,
            )
            raise ReplayError(
                f"Counter {counter} is older than the replay window "
                f"(oldest acceptable: {self._highest_recv_counter - self._window_size + 1})."
            )
        if self._recv_bitmap & (1 << distance):
            security_logger.security(
                EventCode.REPLAY_REJECTED,
                "duplicate counter received",
                counter=counter,
                highest_seen=self._highest_recv_counter,
            )
            raise ReplayError(f"Counter {counter} has already been received (replay).")

    def _mark_seen(self, counter: int):
        if counter > self._highest_recv_counter:
            shift = counter - self._highest_recv_counter
            if shift >= self._window_size:
                self._recv_bitmap = 1
            else:
                self._recv_bitmap = (
                    (self._recv_bitmap << shift) | 1
                ) & self._window_mask
            self._highest_recv_counter = counter
        else:
            distance = self._highest_recv_counter - counter
            self._recv_bitmap |= 1 << distance
