"""One side of an encrypted voice link: does the HELLO + key-exchange
handshake, then offers send_chunk()/recv_chunk() for the audio stream.

Used identically by the Sender, the Receiver, and (twice, once per side)
by the MITM relay -- which is exactly why the MITM is able to run a full
key-substitution attack: from each real peer's point of view it is just
talking to "the other side" using this same class.

Handshake, hardened mode (RSA-OAEP + RSA-PSS):
    initiator                              responder
    --- HELLO(pub, fp) ------------------->
    <-- HELLO(pub, fp) --------------------
    (both sides run on_fingerprint(): trust-on-first-use pin + compare)
    bundle = random AES/DES/HMAC keys
    wrapped = RSA_OAEP_encrypt(bundle, responder_pub)
    sig     = RSA_PSS_sign(wrapped, initiator_priv)
    --- KEYX(wrapped, sig) ---------------->
                                             verify sig with initiator_pub
                                             bundle = RSA_OAEP_decrypt(wrapped, responder_priv)

Handshake, insecure mode (on purpose -- see crypto/kdf.py):
    --- HELLO(pub, fp) [unused, just for symmetry with hardened mode] -->
    <-- HELLO(pub, fp) ----------------------------------------------- --
    des_key = SHA1(shared PIN)[:8]          (both sides already know the PIN)
    --- KEYX({"aes_key": <plain base64, NOT wrapped>}) ---------------->
    (an eavesdropper who just reads this one message off the wire now has
     the whole AES key -- see attacks/passive.py, "key exposed in clear")
"""
from dataclasses import dataclass, field
from typing import Callable, Optional
import socket
import hmac
import json

from securevoice.config import CHUNK_BYTES, MODE_HARDENED
from securevoice.crypto import keys as keymod
from securevoice.crypto import kdf
from securevoice.crypto.layered import (
    SessionKeys, EncryptedChunk, IntegrityError, ReplayError, encrypt_chunk, decrypt_chunk,
    rsa_wrap, rsa_unwrap, rsa_sign, rsa_verify,
)
from securevoice.net.framing import ProtocolError, send_msg, recv_msg, b64e, b64d

FingerprintCallback = Callable[[str, str], bool]  # (peer_name, fingerprint) -> trusted?


def _default_fingerprint_callback(peer_name: str, fingerprint: str) -> bool:
    status, prev = keymod.check_and_pin(peer_name, fingerprint)
    if status == "MISMATCH":
        print(f"  !!! FINGERPRINT MISMATCH for {peer_name}: expected {prev}, got {fingerprint} !!!")
        return False
    return True


@dataclass
class PeerSession:
    my_name: str
    peer_name: str
    mode: str
    own_priv_key: object
    own_pub_pem: str
    pin: str = "4821"                 # shared secret, insecure mode only
    on_fingerprint: FingerprintCallback = field(default=_default_fingerprint_callback)

    peer_pub_pem: str = field(default=None, init=False)
    peer_fingerprint: str = field(default=None, init=False)
    fingerprint_trusted: bool = field(default=True, init=False)
    keys: Optional[SessionKeys] = field(default=None, init=False)
    send_seq: int = field(default=0, init=False)
    last_recv_seq: int = field(default=-1, init=False)
    _initiator: bool = field(default=False, init=False)
    # Raw ciphertext bytes of the chunk recv_chunk() just returned (set even
    # on a HARDENED-mode chunk, before decrypt_chunk() ever runs on it) --
    # lets a caller that wants to demonstrate "this is unreadable before
    # decryption" play/inspect the actual wire bytes, not just know a chunk
    # arrived. None after an END/ERROR message, since those carry no ct.
    last_recv_ct: Optional[bytes] = field(default=None, init=False)
    # Set by recv_chunk() on every END -- whether the SENDER declared that
    # message/call a genuine live call (see VoiceLink.send_end/send_message).
    last_recv_was_live: bool = field(default=False, init=False)
    # Same thing, but per CHUNK rather than only at END -- set by recv_chunk()
    # on every CHUNK, so the receiver (and a relay forwarding chunks) knows
    # immediately whether THIS chunk belongs to a live call or a discrete
    # message, instead of having to wait for the END to find out.
    last_recv_chunk_live: bool = field(default=False, init=False)

    # -- handshake ------------------------------------------------------
    def _exchange_hello(self, sock: socket.socket) -> None:
        my_fp = keymod.fingerprint_of_pem(self.own_pub_pem)
        send_msg(sock, {"type": "HELLO", "name": self.my_name, "pubkey": self.own_pub_pem, "fp": my_fp})
        hello = recv_msg(sock)
        if hello["type"] != "HELLO" or not isinstance(hello.get("pubkey"), str):
            raise ProtocolError("invalid HELLO")
        self.peer_pub_pem = hello["pubkey"]
        self.peer_fingerprint = keymod.fingerprint_of_pem(self.peer_pub_pem)
        if self.mode == MODE_HARDENED:
            if hello.get("fp") != self.peer_fingerprint:
                raise ProtocolError("peer fingerprint does not match its public key")
            self.fingerprint_trusted = self.on_fingerprint(self.peer_name, self.peer_fingerprint)
            if not self.fingerprint_trusted:
                raise ProtocolError("peer fingerprint was rejected")

    def handshake_as_initiator(self, sock: socket.socket) -> SessionKeys:
        self._initiator = True
        self._exchange_hello(sock)
        if self.mode == MODE_HARDENED:
            bundle = kdf.random_session_keys()
            bundle_json = {
                "aes_key": b64e(bundle["aes_key"]),
                "des_key": b64e(bundle["des_key"]),
                "hmac_key": b64e(bundle["hmac_key"]),
            }
            bundle_bytes = json.dumps(bundle_json).encode()
            wrapped = rsa_wrap(bundle_bytes, self.peer_pub_pem)
            sig = rsa_sign(wrapped, self.own_priv_key)
            send_msg(sock, {"type": "KEYX", "mode": self.mode, "wrapped": b64e(wrapped), "sig": b64e(sig)})
            self.keys = SessionKeys(bundle["aes_key"], bundle["des_key"], bundle["hmac_key"])
        else:
            aes_key = kdf.random_session_keys()["aes_key"]
            des_key = kdf.derive_weak_des_key(self.pin)
            send_msg(sock, {"type": "KEYX", "mode": self.mode, "aes_key": b64e(aes_key)})
            self.keys = SessionKeys(aes_key, des_key, hmac_key=b"\x00" * 32)
        return self.keys

    def handshake_as_responder(self, sock: socket.socket) -> SessionKeys:
        self._exchange_hello(sock)
        msg = recv_msg(sock)
        if msg["type"] != "KEYX" or msg.get("mode") != self.mode:
            raise ProtocolError("peers must use the same security mode")
        if self.mode == MODE_HARDENED:
            wrapped = b64d(msg["wrapped"])
            sig = b64d(msg["sig"])
            if not rsa_verify(wrapped, sig, self.peer_pub_pem):
                raise ValueError("RSA-PSS signature on the key bundle did not verify")
            bundle_bytes = rsa_unwrap(wrapped, self.own_priv_key)
            bundle_json = json.loads(bundle_bytes.decode())
            self.keys = SessionKeys(b64d(bundle_json["aes_key"]), b64d(bundle_json["des_key"]), b64d(bundle_json["hmac_key"]))
        else:
            aes_key = b64d(msg["aes_key"])
            des_key = kdf.derive_weak_des_key(self.pin)
            self.keys = SessionKeys(aes_key, des_key, hmac_key=b"\x00" * 32)
        return self.keys

    # -- audio stream -----------------------------------------------------
    def send_chunk(self, sock: socket.socket, pcm_bytes: bytes, live: bool = False) -> int:
        seq = self.send_seq
        self.send_seq += 1
        enc = encrypt_chunk(self.keys, seq, pcm_bytes, self.mode, direction=self._direction(sending=True))
        send_msg(sock, {
            "type": "CHUNK", "seq": enc.seq, "ct": b64e(enc.ct),
            "iv_des": b64e(enc.iv_des) if enc.iv_des else None,
            "iv_aes": b64e(enc.iv_aes) if enc.iv_aes else None,
            "mac": b64e(enc.mac) if enc.mac else None,
            # Same UI-hint-only status as END's "live" flag below (not
            # covered by any MAC) -- but known PER CHUNK, as it's sent,
            # rather than only once the whole message/call ends. This is
            # what lets the receiver (and a relay forwarding chunks) tell
            # a live call's chunk from a discrete push-to-talk message's
            # chunk the instant it arrives, instead of only at the END.
            "live": bool(live),
        })
        return seq

    def recv_chunk(self, sock: socket.socket):
        """Returns (seq, pcm_bytes) for a CHUNK, or ("END", total_bytes),
        or ("ERROR", reason) for any other control message. total_bytes is
        the exact, un-padded length of the original recording, so the
        receiver can trim the zero-padding that was added to the last
        chunk before it was encrypted (see audio_io.chunk_pcm)."""
        msg = recv_msg(sock)
        self.last_recv_ct = None
        if msg["type"] == "END":
            if self.mode == MODE_HARDENED:
                seq, total, mac = msg.get("seq"), msg.get("len"), msg.get("mac")
                if (type(seq) is not int or not 0 <= seq < 2**64
                        or (total is not None and (type(total) is not int or total < 0))
                        or not isinstance(mac, str) or not mac.isascii()
                        or not hmac.compare_digest(mac, self._end_mac(seq, total, sending=False))):
                    raise IntegrityError("invalid authenticated END")
                if seq <= self.last_recv_seq:
                    raise ReplayError("replayed END")
                self.last_recv_seq = seq
            # Metadata only, not authenticated by the hardened-mode MAC
            # (which still only covers seq/len) -- it's purely a UI hint
            # for "was this a genuine live call or a discrete push-to-talk
            # message", never relied on for security, so a tampered value
            # here can at worst mislabel a chat bubble, not break anything
            # the crypto actually protects.
            self.last_recv_was_live = bool(msg.get("live", False))
            return "END", msg.get("len")
        if msg["type"] != "CHUNK":
            return "ERROR", f"unexpected message type {msg['type']}"
        chunk = EncryptedChunk(
            seq=msg["seq"], ct=b64d(msg["ct"]),
            iv_des=b64d(msg["iv_des"]) if msg.get("iv_des") else None,
            iv_aes=b64d(msg["iv_aes"]) if msg.get("iv_aes") else None,
            mac=b64d(msg["mac"]) if msg.get("mac") else None,
        )
        if (type(chunk.seq) is not int or not 0 <= chunk.seq < 2**64
                or not 0 < len(chunk.ct) <= CHUNK_BYTES + 32):
            raise ProtocolError("invalid audio chunk")
        if self.mode == MODE_HARDENED and (
                len(chunk.mac or b"") != 32 or len(chunk.iv_des or b"") != 8
                or len(chunk.iv_aes or b"") != 16):
            raise IntegrityError("invalid audio authentication fields")
        # Captured BEFORE decrypt_chunk() runs (and before it can raise), so
        # a caller that wants to show "this is what was actually on the wire,
        # still unreadable" always gets it, even for a chunk that turns out
        # to fail its MAC check.
        self.last_recv_ct = chunk.ct
        self.last_recv_chunk_live = bool(msg.get("live", False))
        pcm = decrypt_chunk(self.keys, chunk, self.mode, self.last_recv_seq, direction=self._direction(sending=False))
        if not 0 < len(pcm) <= CHUNK_BYTES or len(pcm) % 2:
            raise ProtocolError("invalid PCM size")
        self.last_recv_seq = chunk.seq
        return chunk.seq, pcm

    def send_end(self, sock: socket.socket, total_bytes: int | None = None, live: bool = False) -> None:
        msg = {"type": "END", "len": total_bytes, "live": bool(live)}
        if self.mode == MODE_HARDENED:
            seq = self.send_seq
            self.send_seq += 1
            msg.update(seq=seq, mac=self._end_mac(seq, total_bytes, sending=True))
        send_msg(sock, msg)

    def _direction(self, *, sending: bool) -> str:
        """Which role (initiator/responder) a message was SENT in -- used to
        bind both CHUNK MACs (layered.py's encrypt_chunk/decrypt_chunk) and
        END MACs (_end_mac below) to a direction, so a chunk/END this side
        sent can never be echoed back and accepted as if it came from the
        peer (reflection attack) -- see encrypt_chunk's docstring."""
        return "initiator" if self._initiator == sending else "responder"

    def _end_mac(self, seq: int, total_bytes: int | None, *, sending: bool) -> str:
        direction = self._direction(sending=sending)
        payload = f"{direction}:{seq}:{total_bytes}".encode("ascii")
        return hmac.new(self.keys.hmac_key, b"SecureVoice END\x00" + payload, "sha256").hexdigest()
