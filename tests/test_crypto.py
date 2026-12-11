"""Unit tests, Part 1: the cryptography layer.

Includes textbook known-answer-test (KAT) vectors for DES and AES so a
reviewer can see our implementation matches the published standard, not
just that encrypt(decrypt(x)) == x (which would pass even for a broken
cipher)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.Cipher import AES, DES
from Crypto.PublicKey import RSA

from securevoice.crypto.layered import (
    SessionKeys, EncryptedChunk, encrypt_chunk, decrypt_chunk,
    rsa_wrap, rsa_unwrap, rsa_sign, rsa_verify,
    IntegrityError, ReplayError,
)
from securevoice.crypto.kdf import derive_weak_des_key, random_session_keys
from securevoice.config import MODE_HARDENED, MODE_INSECURE


class TestKnownAnswerVectors(unittest.TestCase):
    """Raw-primitive KAT vectors, no padding involved (single exact block)."""

    def test_aes128_fips197_vector(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        ct = AES.new(key, AES.MODE_ECB).encrypt(plaintext)
        self.assertEqual(ct, expected_ct, "AES-128 ECB must match the FIPS-197 Appendix B test vector")
        pt = AES.new(key, AES.MODE_ECB).decrypt(ct)
        self.assertEqual(pt, plaintext)

    def test_des_classic_vector(self):
        key = bytes.fromhex("133457799BBCDFF1")
        plaintext = bytes.fromhex("0123456789ABCDEF")
        expected_ct = bytes.fromhex("85E813540F0AB405")
        ct = DES.new(key, DES.MODE_ECB).encrypt(plaintext)
        self.assertEqual(ct, expected_ct, "DES ECB must match the classic FIPS 46-3 textbook vector")


class TestLayeredPipeline(unittest.TestCase):
    """The actual DES->AES(->HMAC) pipeline used by the project, with
    arbitrary-length plaintext (i.e. padding is exercised)."""

    def setUp(self):
        bundle = random_session_keys()
        self.keys = SessionKeys(bundle["aes_key"], bundle["des_key"], bundle["hmac_key"])
        self.plaintext = os.urandom(6400)  # one real 200ms audio chunk's worth of bytes

    def test_hardened_roundtrip(self):
        enc = encrypt_chunk(self.keys, seq=0, plaintext=self.plaintext, mode=MODE_HARDENED)
        self.assertIsNotNone(enc.iv_des)
        self.assertIsNotNone(enc.iv_aes)
        self.assertIsNotNone(enc.mac)
        pt = decrypt_chunk(self.keys, enc, MODE_HARDENED, last_seq=-1)
        self.assertEqual(pt, self.plaintext)

    def test_insecure_roundtrip(self):
        enc = encrypt_chunk(self.keys, seq=0, plaintext=self.plaintext, mode=MODE_INSECURE)
        self.assertIsNone(enc.iv_des)
        self.assertIsNone(enc.mac)
        pt = decrypt_chunk(self.keys, enc, MODE_INSECURE, last_seq=-1)
        self.assertEqual(pt, self.plaintext)

    def test_hardened_detects_tampering(self):
        enc = encrypt_chunk(self.keys, seq=0, plaintext=self.plaintext, mode=MODE_HARDENED)
        tampered = EncryptedChunk(enc.seq, bytes([enc.ct[0] ^ 0x01]) + enc.ct[1:], enc.iv_des, enc.iv_aes, enc.mac)
        with self.assertRaises(IntegrityError):
            decrypt_chunk(self.keys, tampered, MODE_HARDENED, last_seq=-1)

    def test_insecure_does_not_detect_tampering_cleanly(self):
        """The point being demonstrated: insecure mode has no MAC, so a
        tampered chunk either decrypts to garbage silently or raises a
        padding error -- it is never *detected and reported* as the
        hardened mode does. Either outcome proves the missing integrity
        layer, so both are accepted here."""
        enc = encrypt_chunk(self.keys, seq=0, plaintext=self.plaintext, mode=MODE_INSECURE)
        tampered = EncryptedChunk(enc.seq, bytes([enc.ct[0] ^ 0x01]) + enc.ct[1:], None, None, None)
        try:
            pt = decrypt_chunk(self.keys, tampered, MODE_INSECURE, last_seq=-1)
            self.assertNotEqual(pt, self.plaintext)  # "succeeded" but produced garbage
        except Exception:
            pass  # padding error on garbled plaintext is also an acceptable outcome here

    def test_hardened_detects_replay(self):
        enc = encrypt_chunk(self.keys, seq=5, plaintext=self.plaintext, mode=MODE_HARDENED)
        decrypt_chunk(self.keys, enc, MODE_HARDENED, last_seq=4)       # first delivery: fine
        with self.assertRaises(ReplayError):
            decrypt_chunk(self.keys, enc, MODE_HARDENED, last_seq=5)   # replayed: must be rejected

    def test_hardened_detects_reflection(self):
        """Both peers of one call share the SAME SessionKeys (that is how
        the hybrid key exchange works), so without a direction label a
        malicious peer/relay could echo a chunk straight back to its own
        sender and have it pass the MAC + "new sequence number" checks
        (a reflection attack). encrypt_chunk/decrypt_chunk's `direction`
        parameter must make that fail."""
        enc = encrypt_chunk(self.keys, seq=5, plaintext=self.plaintext, mode=MODE_HARDENED,
                             direction="initiator")
        # The legitimate receiver decrypts it as a message sent BY the
        # initiator -- must succeed.
        pt = decrypt_chunk(self.keys, enc, MODE_HARDENED, last_seq=4, direction="initiator")
        self.assertEqual(pt, self.plaintext)
        # Echoing the exact same wire bytes back to the original sender,
        # who would decrypt it expecting a message sent BY the responder
        # (its peer) -- must be rejected, not silently accepted as "new".
        with self.assertRaises(IntegrityError):
            decrypt_chunk(self.keys, enc, MODE_HARDENED, last_seq=4, direction="responder")


class TestWeakKdf(unittest.TestCase):
    def test_same_pin_same_key(self):
        self.assertEqual(derive_weak_des_key("4821"), derive_weak_des_key("4821"))

    def test_different_pin_different_key(self):
        self.assertNotEqual(derive_weak_des_key("4821"), derive_weak_des_key("1234"))

    def test_key_length(self):
        self.assertEqual(len(derive_weak_des_key("0000")), 8)


class TestRsaLayer(unittest.TestCase):
    def setUp(self):
        self.alice = RSA.generate(2048)
        self.bob = RSA.generate(2048)
        self.bob_pub_pem = self.bob.public_key().export_key().decode()
        self.alice_pub_pem = self.alice.public_key().export_key().decode()

    def test_wrap_unwrap_roundtrip(self):
        secret = os.urandom(32)
        wrapped = rsa_wrap(secret, self.bob_pub_pem)
        self.assertNotEqual(wrapped, secret)
        recovered = rsa_unwrap(wrapped, self.bob)
        self.assertEqual(recovered, secret)

    def test_sign_verify(self):
        data = b"session key bundle bytes"
        sig = rsa_sign(data, self.alice)
        self.assertTrue(rsa_verify(data, sig, self.alice_pub_pem))

    def test_verify_fails_for_wrong_signer(self):
        data = b"session key bundle bytes"
        sig = rsa_sign(data, self.alice)
        self.assertFalse(rsa_verify(data, sig, self.bob_pub_pem))

    def test_verify_fails_for_tampered_data(self):
        data = b"session key bundle bytes"
        sig = rsa_sign(data, self.alice)
        self.assertFalse(rsa_verify(data + b"x", sig, self.alice_pub_pem))


if __name__ == "__main__":
    unittest.main()
