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

from securevoice.config import MODE_HARDENED, MODE_INSECURE
from securevoice.crypto import keys as keymod
from securevoice.crypto import kdf
from securevoice.crypto.layered import (
    SessionKeys, EncryptedChunk, encrypt_chunk, decrypt_chunk,
    rsa_wrap, rsa_unwrap, rsa_sign, rsa_verify,
)
from securevoice.net.framing import send_msg, recv_msg, b64e, b64d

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

    # -- handshake ------------------------------------------------------
    def _exchange_hello(self, sock: socket.socket) -> None:
        my_fp = keymod.fingerprint_of_pem(self.own_pub_pem)
        send_msg(sock, {"type": "HELLO", "name": self.my_name, "pubkey": self.own_pub_pem, "fp": my_fp})
        hello = recv_msg(sock)
        assert hello["type"] == "HELLO"
        self.peer_pub_pem = hello["pubkey"]
        self.peer_fingerprint = hello["fp"]
        self.fingerprint_trusted = self.on_fingerprint(self.peer_name, self.peer_fingerprint)

    def handshake_as_initiator(self, sock: socket.socket) -> SessionKeys:
        self._exchange_hello(sock)
        if self.mode == MODE_HARDENED:
            bundle = kdf.random_session_keys()
            bundle_json = {
                "aes_key": b64e(bundle["aes_key"]),
                "des_key": b64e(bundle["des_key"]),
                "hmac_key": b64e(bundle["hmac_key"]),
            }
            import json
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
        assert msg["type"] == "KEYX"
        if msg["mode"] == MODE_HARDENED:
            wrapped = b64d(msg["wrapped"])
            sig = b64d(msg["sig"])
            if not rsa_verify(wrapped, sig, self.peer_pub_pem):
                raise ValueError("RSA-PSS signature on the key bundle did not verify")
            import json
            bundle_bytes = rsa_unwrap(wrapped, self.own_priv_key)
            bundle_json = json.loads(bundle_bytes.decode())
            self.keys = SessionKeys(b64d(bundle_json["aes_key"]), b64d(bundle_json["des_key"]), b64d(bundle_json["hmac_key"]))
        else:
            aes_key = b64d(msg["aes_key"])
            des_key = kdf.derive_weak_des_key(self.pin)
            self.keys = SessionKeys(aes_key, des_key, hmac_key=b"\x00" * 32)
        return self.keys

    # -- audio stream -----------------------------------------------------
    def send_chunk(self, sock: socket.socket, pcm_bytes: bytes) -> int:
        seq = self.send_seq
        self.send_seq += 1
        enc = encrypt_chunk(self.keys, seq, pcm_bytes, self.mode)
        send_msg(sock, {
            "type": "CHUNK", "seq": enc.seq, "ct": b64e(enc.ct),
            "iv_des": b64e(enc.iv_des) if enc.iv_des else None,
            "iv_aes": b64e(enc.iv_aes) if enc.iv_aes else None,
            "mac": b64e(enc.mac) if enc.mac else None,
        })
        return seq

    def recv_chunk(self, sock: socket.socket):
        """Returns (seq, pcm_bytes) for a CHUNK, or ("END", total_bytes),
        or ("ERROR", reason) for any other control message. total_bytes is
        the exact, un-padded length of the original recording, so the
        receiver can trim the zero-padding that was added to the last
        chunk before it was encrypted (see audio_io.chunk_pcm)."""
        msg = recv_msg(sock)
        if msg["type"] == "END":
            return "END", msg.get("len")
        if msg["type"] != "CHUNK":
            return "ERROR", f"unexpected message type {msg['type']}"
        chunk = EncryptedChunk(
            seq=msg["seq"], ct=b64d(msg["ct"]),
            iv_des=b64d(msg["iv_des"]) if msg.get("iv_des") else None,
            iv_aes=b64d(msg["iv_aes"]) if msg.get("iv_aes") else None,
            mac=b64d(msg["mac"]) if msg.get("mac") else None,
        )
        pcm = decrypt_chunk(self.keys, chunk, self.mode, self.last_recv_seq)
        self.last_recv_seq = chunk.seq
        return chunk.seq, pcm

    def send_end(self, sock: socket.socket, total_bytes: int | None = None) -> None:
        send_msg(sock, {"type": "END", "len": total_bytes})
