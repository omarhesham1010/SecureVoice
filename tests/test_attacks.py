"""Unit tests, Part 3: the attack/cryptanalysis tooling itself, so the
demo scripts used live in the discussion are not untested code."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.Cipher import DES

from securevoice.attacks.bruteforce import brute_force_weak_pin, estimate_real_des_time
from securevoice.attacks.passive import (
    load_capture, key_exposure_scan, entropy_report, ecb_pattern_scan, traffic_analysis_report,
)
from securevoice.crypto.kdf import derive_weak_des_key
from securevoice.net.framing import b64e
from securevoice.net.relay_active import ActiveKeySubRelay
from securevoice.config import MODE_HARDENED


class TestBruteForce(unittest.TestCase):
    def test_finds_known_pin_quickly(self):
        pin = "0931"
        block = b"VOICEMSG"
        ct = DES.new(derive_weak_des_key(pin), DES.MODE_ECB).encrypt(block)
        result = brute_force_weak_pin(ct, known_plaintext_prefix=b"VOICE")
        self.assertTrue(result.found)
        self.assertEqual(result.pin, pin)
        self.assertLess(result.seconds, 5.0)

    def test_extrapolation_is_much_larger_than_demo(self):
        extrap = estimate_real_des_time(keys_per_second=50_000)
        self.assertGreater(extrap["real_des_keyspace"], 10_000)       # the demo keyspace
        self.assertGreater(extrap["single_core_years"], 1000)          # real DES is not feasible on one core


class TestPassiveAnalysis(unittest.TestCase):
    def _write_capture(self, records):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return path

    def test_key_exposure_found_in_insecure_capture(self):
        records = [{"type": "KEYX", "mode": "insecure", "dir": "a2b", "t": 0.0, "aes_key": b64e(b"x" * 32)}]
        path = self._write_capture(records)
        try:
            loaded = load_capture(path)
            findings = key_exposure_scan(loaded)
            self.assertEqual(len(findings), 1)
        finally:
            os.remove(path)

    def test_no_key_exposure_in_hardened_capture(self):
        records = [{"type": "KEYX", "mode": "hardened", "dir": "a2b", "t": 0.0, "wrapped": "abc==", "sig": "def=="}]
        path = self._write_capture(records)
        try:
            findings = key_exposure_scan(load_capture(path))
            self.assertEqual(len(findings), 0)
        finally:
            os.remove(path)

    def test_ecb_mode_shows_repeated_blocks_for_silence(self):
        silence_block = b"\x00" * 16
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(silence_block * 4)} for _ in range(20)]
        path = self._write_capture(ct_records)
        try:
            scan = ecb_pattern_scan(load_capture(path), direction="a2b")
            self.assertGreater(scan["repeat_ratio"], 0.9)  # every block is identical -> almost all "repeated"
        finally:
            os.remove(path)

    def test_cbc_random_blocks_show_no_repeats(self):
        import os as _os
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(_os.urandom(64))} for _ in range(20)]
        path = self._write_capture(ct_records)
        try:
            scan = ecb_pattern_scan(load_capture(path), direction="a2b")
            self.assertLess(scan["repeat_ratio"], 0.05)
        finally:
            os.remove(path)

    def test_entropy_of_random_bytes_is_high(self):
        import os as _os
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(_os.urandom(256))} for _ in range(10)]
        path = self._write_capture(ct_records)
        try:
            report = entropy_report(load_capture(path), direction="a2b")
            self.assertGreater(report.mean_entropy, 7.0)  # close to the max of 8.0 bits/byte
        finally:
            os.remove(path)

    def test_traffic_analysis_recovers_message_count_and_duration_without_decrypting(self):
        # Two messages on a2b: 5 chunks (=1.0s at CHUNK_MS=200) then 10 chunks (=2.0s),
        # with a 3s gap between them -- none of this needs the ciphertext at all.
        records = (
            [{"type": "CHUNK", "dir": "a2b", "t": float(i)} for i in range(5)]
            + [{"type": "END", "dir": "a2b", "t": 5.0}]
            + [{"type": "CHUNK", "dir": "a2b", "t": 8.0 + i} for i in range(10)]
            + [{"type": "END", "dir": "a2b", "t": 18.0}]
        )
        path = self._write_capture(records)
        try:
            report = traffic_analysis_report(load_capture(path), direction="a2b")
            self.assertEqual(report.n_messages, 2)
            self.assertAlmostEqual(report.message_durations_s[0], 1.0, places=3)
            self.assertAlmostEqual(report.message_durations_s[1], 2.0, places=3)
            self.assertEqual(len(report.inter_message_gaps_s), 1)
            self.assertAlmostEqual(report.inter_message_gaps_s[0], 13.0, places=3)
        finally:
            os.remove(path)

    def test_traffic_analysis_ignores_other_direction(self):
        records = [{"type": "CHUNK", "dir": "b2a", "t": 0.0}, {"type": "END", "dir": "b2a", "t": 1.0}]
        path = self._write_capture(records)
        try:
            report = traffic_analysis_report(load_capture(path), direction="a2b")
            self.assertEqual(report.n_messages, 0)
        finally:
            os.remove(path)


class TestMitmListenButton(unittest.TestCase):
    """ActiveKeySubRelay.play_last() -- no sockets needed, the constructor
    doesn't open any network connection until .run() is called."""

    def test_play_last_false_when_nothing_intercepted_yet(self):
        relay = ActiveKeySubRelay("127.0.0.1", 0, 0, MODE_HARDENED, on_event=lambda *a: None)
        self.assertIsNone(relay.last_pcm)
        self.assertFalse(relay.play_last())

    def test_play_last_true_after_a_message_was_decrypted(self):
        relay = ActiveKeySubRelay("127.0.0.1", 0, 0, MODE_HARDENED, on_event=lambda *a: None)
        relay.last_pcm = b"\x00\x01" * 100
        relay.last_label = "A->B"
        self.assertTrue(relay.play_last())  # headless CI: play_pcm() is a safe no-op, listening works on real audio HW


if __name__ == "__main__":
    unittest.main()
