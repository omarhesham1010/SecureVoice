"""Per-laptop RSA identity: a long-term keypair plus a short human-readable
fingerprint, and a tiny "pinned fingerprints" store (trust-on-first-use)
used to catch the MITM key-substitution attack in hardened mode.

This is deliberately the same idea Signal/WhatsApp call a "safety number":
cryptographic signatures alone never stop a MITM that is willing to hand out
*its own* public key instead of the real peer's -- only an out-of-band
comparison of a fingerprint does. That is the whole point of Attack #1 in
docs/IEEE_Paper_Outline.md.
"""
import hashlib
import json
import os

from Crypto.PublicKey import RSA

from securevoice.config import IDENTITY_DIR, RSA_KEY_BITS

PINS_PATH = os.path.join(IDENTITY_DIR, "pinned_fingerprints.json")


def key_paths(role_name: str):
    priv = os.path.join(IDENTITY_DIR, f"{role_name}_private.pem")
    pub = os.path.join(IDENTITY_DIR, f"{role_name}_public.pem")
    return priv, pub


def load_or_create_identity(role_name: str):
    """Returns (RSA private key object, PEM str of the public key)."""
    priv_path, pub_path = key_paths(role_name)
    if os.path.exists(priv_path):
        with open(priv_path, "rb") as f:
            key = RSA.import_key(f.read())
    else:
        key = RSA.generate(RSA_KEY_BITS)
        with open(priv_path, "wb") as f:
            f.write(key.export_key())
        with open(pub_path, "wb") as f:
            f.write(key.public_key().export_key())
    pub_pem = key.public_key().export_key().decode()
    return key, pub_pem


def fingerprint_of_pem(pub_pem: str) -> str:
    """SHA-256 of the public key, shown as 8 groups of 4 hex chars -- short
    enough to read aloud or compare over a phone call / in person."""
    digest = hashlib.sha256(pub_pem.encode()).hexdigest()
    groups = [digest[i:i + 4] for i in range(0, 32, 4)]
    return " ".join(groups)


def _load_pins() -> dict:
    if not os.path.exists(PINS_PATH):
        return {}
    with open(PINS_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_pins(pins: dict) -> None:
    with open(PINS_PATH, "w", encoding="utf-8") as f:
        json.dump(pins, f, indent=2)


def check_and_pin(peer_name: str, fingerprint: str):
    """Trust-on-first-use. Returns (status, previous_fingerprint_or_None).

    status is one of: "new" (first time we see this peer, now pinned),
    "match" (fingerprint matches what we pinned before), or
    "MISMATCH" (fingerprint changed -- classic sign of a MITM key swap).
    """
    pins = _load_pins()
    prev = pins.get(peer_name)
    if prev is None:
        pins[peer_name] = fingerprint
        _save_pins(pins)
        return "new", None
    if prev == fingerprint:
        return "match", prev
    return "MISMATCH", prev


def forget_pin(peer_name: str) -> None:
    pins = _load_pins()
    pins.pop(peer_name, None)
    _save_pins(pins)
