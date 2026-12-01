"""Key derivation for the two modes.

Hardened mode: every key (AES-256, DES-56, HMAC-256) is a fresh
os.urandom() value generated per call, wrapped for the peer with RSA-OAEP.
There is nothing to derive from a password, so nothing to brute-force.

Insecure mode (on purpose, for the brute-force demo in
attacks/bruteforce.py): the DES key is derived from a short numeric PIN
with a single SHA-1 round -- no salt, no iteration count. This is exactly
the kind of "secret phrase typed into a legacy tool" mistake the rubric's
brute-force / statistical-attack bullet points are about. Shrinking the PIN
to 4 digits (10,000 keys) is what makes the *live* demo finish in well
under a second; Section V of the paper extrapolates the same measured
keys/second rate to real DES's 2**56 keyspace to make the point that the
algorithm itself (56-bit keys) is the real weakness, not just our demo PIN.
"""
import hashlib
import os

from securevoice.config import AES_KEY_BYTES, DES_KEY_BYTES, HMAC_KEY_BYTES


def random_session_keys():
    return {
        "aes_key": os.urandom(AES_KEY_BYTES),
        "des_key": os.urandom(DES_KEY_BYTES),
        "hmac_key": os.urandom(HMAC_KEY_BYTES),
    }


def derive_weak_des_key(pin: str) -> bytes:
    """pin: a short digit string, e.g. "4821". Deliberately weak KDF."""
    digest = hashlib.sha1(pin.encode()).digest()
    return digest[:DES_KEY_BYTES]
