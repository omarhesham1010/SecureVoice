"""The three sequential cryptography layers required by the rubric, plus the
RSA key-exchange/signature layer and the HMAC integrity layer.

    plaintext (one 200ms PCM chunk)
        -> Layer 1: DES   (legacy, 56-bit block cipher)
        -> Layer 2: AES-256 (modern block cipher)
        -> Layer 3: HMAC-SHA256 (integrity / tamper detection -- hardened
                     mode only; this is what "encrypt-then-MAC" means)

RSA (2048-bit, OAEP for secrecy + PSS for authenticity) is a fourth
algorithm, but it only ever touches the small one-time session-key bundle,
never the audio itself -- that is the standard "hybrid encryption" design
and the reason real protocols (TLS, Signal, PGP) all work this way: RSA is
too slow for bulk data, and only needs to protect a few dozen bytes.

Two block-cipher modes are deliberately offered:

  ECB (insecure mode)  -- same plaintext block -> same ciphertext block,
      every time, for the life of the key. This is *exactly* the property
      Attack passive-1 (ECB pattern leak) in attacks/passive.py exploits:
      silence in the recorded voice message repeats the same PCM block
      many times in a row, so an eavesdropper sees obviously repeating
      ciphertext blocks without decrypting anything.

  CBC (hardened mode) -- a fresh random IV per chunk is XORed in before
      the first block, so the same plaintext never produces the same
      ciphertext twice. Combined with HMAC-SHA256 (encrypt-then-MAC) this
      also gives tamper detection: flipping one bit of ciphertext changes
      the decrypted block (CBC's "n-1 blocks garbled" property) *and*
      invalidates the MAC, so the receiver can tell the chunk was touched
      before it even tries to decrypt it.
"""
from dataclasses import dataclass

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad
import hashlib
import hmac
import os

from securevoice.config import MODE_HARDENED, MODE_INSECURE


class IntegrityError(Exception):
    """Raised when the HMAC over a received chunk does not match -- the
    bytes were altered (or the wrong key is being used)."""


class ReplayError(Exception):
    """Raised when a chunk's sequence number is not strictly greater than
    the last one accepted -- the bytes were seen before (replay attack)."""


# --------------------------------------------------------------------- #
# Layer 1 + Layer 2: the block-cipher "sandwich"
# --------------------------------------------------------------------- #

def des_encrypt(key: bytes, plaintext: bytes, mode: str, iv: bytes | None = None) -> bytes:
    if mode == MODE_HARDENED:
        cipher = DES.new(key, DES.MODE_CBC, iv)
    else:
        cipher = DES.new(key, DES.MODE_ECB)
    return cipher.encrypt(pad(plaintext, DES.block_size))


def des_decrypt(key: bytes, ciphertext: bytes, mode: str, iv: bytes | None = None) -> bytes:
    if mode == MODE_HARDENED:
        cipher = DES.new(key, DES.MODE_CBC, iv)
    else:
        cipher = DES.new(key, DES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), DES.block_size)


def aes_encrypt(key: bytes, plaintext: bytes, mode: str, iv: bytes | None = None) -> bytes:
    if mode == MODE_HARDENED:
        cipher = AES.new(key, AES.MODE_CBC, iv)
    else:
        cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(pad(plaintext, AES.block_size))


def aes_decrypt(key: bytes, ciphertext: bytes, mode: str, iv: bytes | None = None) -> bytes:
    if mode == MODE_HARDENED:
        cipher = AES.new(key, AES.MODE_CBC, iv)
    else:
        cipher = AES.new(key, AES.MODE_ECB)
    return unpad(cipher.decrypt(ciphertext), AES.block_size)


@dataclass
class SessionKeys:
    aes_key: bytes
    des_key: bytes
    hmac_key: bytes


@dataclass
class EncryptedChunk:
    seq: int
    ct: bytes
    iv_des: bytes | None = None   # None in insecure mode (ECB has no IV)
    iv_aes: bytes | None = None
    mac: bytes | None = None      # None in insecure mode (no integrity layer)


def encrypt_chunk(keys: SessionKeys, seq: int, plaintext: bytes, mode: str, direction: str = "") -> EncryptedChunk:
    """plaintext -> DES -> AES -> (HMAC, hardened mode only).

    `direction` ("initiator"/"responder", same convention as
    peer_session.py's `_end_mac`) is folded into the MAC alongside the
    other fields -- without it, a chunk this side sent and a chunk this
    side received under the SAME session keys would have identical MACs
    for the same (seq, iv_des, iv_aes, ct), so a malicious peer (or an
    active relay) could echo a chunk straight back to its sender: the MAC
    still validates and the sequence number still looks "new" from the
    receiving side's own counter, so the sender could be fooled into
    accepting its own audio as if it came from the real peer (a reflection
    attack). Binding the direction a chunk was sent IN to the MAC closes
    this the same way `_end_mac` already does for END messages."""
    iv_des = os.urandom(DES.block_size) if mode == MODE_HARDENED else None
    iv_aes = os.urandom(AES.block_size) if mode == MODE_HARDENED else None

    layer1 = des_encrypt(keys.des_key, plaintext, mode, iv_des)      # Layer 1: DES
    layer2 = aes_encrypt(keys.aes_key, layer1, mode, iv_aes)         # Layer 2: AES

    mac = None
    if mode == MODE_HARDENED:                                          # Layer 3: HMAC (encrypt-then-MAC)
        mac = _compute_mac(keys.hmac_key, seq, iv_des, iv_aes, layer2, direction)

    return EncryptedChunk(seq=seq, ct=layer2, iv_des=iv_des, iv_aes=iv_aes, mac=mac)


def decrypt_chunk(keys: SessionKeys, chunk: EncryptedChunk, mode: str, last_seq: int, direction: str = "") -> bytes:
    """Reverses encrypt_chunk. Raises IntegrityError / ReplayError in
    hardened mode when a check fails; insecure mode performs no checks at
    all (that absence is itself the point being demonstrated). `direction`
    must be the direction the chunk was SENT in (i.e. the sender's role),
    same value the sender passed to encrypt_chunk -- see encrypt_chunk's
    docstring for why this matters (reflection-attack prevention)."""
    if mode == MODE_HARDENED:
        expected = _compute_mac(keys.hmac_key, chunk.seq, chunk.iv_des, chunk.iv_aes, chunk.ct, direction)
        if not hmac.compare_digest(expected, chunk.mac):
            raise IntegrityError(f"HMAC mismatch on seq={chunk.seq}: chunk was modified in transit")
        if chunk.seq <= last_seq:
            raise ReplayError(f"seq={chunk.seq} <= last accepted seq={last_seq}: replayed/duplicate chunk")

    layer1 = aes_decrypt(keys.aes_key, chunk.ct, mode, chunk.iv_aes)      # undo Layer 2: AES
    plaintext = des_decrypt(keys.des_key, layer1, mode, chunk.iv_des)     # undo Layer 1: DES
    return plaintext


def _compute_mac(hmac_key: bytes, seq: int, iv_des: bytes | None, iv_aes: bytes | None, ct: bytes,
                  direction: str = "") -> bytes:
    msg = direction.encode("ascii") + b":" + seq.to_bytes(8, "big") + (iv_des or b"") + (iv_aes or b"") + ct
    return hmac.new(hmac_key, msg, hashlib.sha256).digest()


# --------------------------------------------------------------------- #
# RSA layer: wraps/signs the one-time session-key bundle only.
# --------------------------------------------------------------------- #

def rsa_wrap(bundle_bytes: bytes, recipient_pub_pem: str) -> bytes:
    pub = RSA.import_key(recipient_pub_pem)
    # hashAlgo=SHA256 (PyCryptodome defaults OAEP to SHA-1 otherwise) --
    # not a practical break at 2048-bit RSA either way, just keeping the
    # "SHA-256 only" story in the paper/slides literally true everywhere.
    return PKCS1_OAEP.new(pub, hashAlgo=SHA256).encrypt(bundle_bytes)


def rsa_unwrap(wrapped: bytes, own_priv_key) -> bytes:
    return PKCS1_OAEP.new(own_priv_key, hashAlgo=SHA256).decrypt(wrapped)


def rsa_sign(data: bytes, own_priv_key) -> bytes:
    h = SHA256.new(data)
    return pss.new(own_priv_key).sign(h)


def rsa_verify(data: bytes, signature: bytes, signer_pub_pem: str) -> bool:
    pub = RSA.import_key(signer_pub_pem)
    h = SHA256.new(data)
    try:
        pss.new(pub).verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False
