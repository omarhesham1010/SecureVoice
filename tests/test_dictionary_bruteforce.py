"""Unit tests for the real dictionary+rules password attack (replaces a
literal multi-million-word list with a small base wordlist + fast mutation
rules, see securevoice/attacks/dictionary_bruteforce.py's module docstring).

The ~3M candidate set is built ONCE for the whole class (setUpClass), not
per test -- expand_candidates() + the multiprocessing Pool each test spawns
are real CPU work; re-running the expansion eight times needlessly burned
CPU and made unrelated socket-timing tests elsewhere in the suite flaky
when run in the same session."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.attacks.dictionary_bruteforce import (
    brute_force_dictionary, expand_candidates, BASE_WORDLIST,
)


class TestDictionaryBruteForce(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cands = expand_candidates()

    def test_expand_candidates_lands_near_three_million(self):
        # Tuned to the same order of magnitude as a literal 3-million-word
        # file, but generated from ~550 base words instead of stored as one.
        self.assertGreater(len(self.cands), 2_000_000)
        self.assertLess(len(self.cands), 5_000_000)
        self.assertGreater(len(self.cands), len(BASE_WORDLIST))

    def test_finds_base_word_unmodified(self):
        result = brute_force_dictionary("password", candidates=self.cands, processes=2)
        self.assertTrue(result.found)
        self.assertEqual(result.password, "password")
        self.assertFalse(result.case_insensitive_only)

    def test_finds_capitalized_variant(self):
        result = brute_force_dictionary("Security2026", candidates=self.cands, processes=2)
        self.assertTrue(result.found)

    def test_finds_leetspeak_variant(self):
        result = brute_force_dictionary("s3cur1ty", candidates=self.cands, processes=2)
        self.assertTrue(result.found)
        self.assertEqual(result.password, "s3cur1ty")

    def test_case_insensitive_match_is_flagged(self):
        # Forms generated are lower/Capitalized/UPPER/leet, never this exact
        # mixed case -- so a hit here can only come from the ci fallback pass.
        result = brute_force_dictionary("PaSsWoRd", candidates=self.cands, processes=2)
        self.assertTrue(result.found)
        self.assertTrue(result.case_insensitive_only)

    def test_not_found_for_unrelated_string(self):
        result = brute_force_dictionary("xyzzy-not-a-real-candidate-42", candidates=self.cands, processes=2)
        self.assertFalse(result.found)
        self.assertIsNone(result.password)

    def test_full_scan_of_three_million_finishes_within_a_demo_timeframe(self):
        result = brute_force_dictionary("definitely-not-a-candidate-42", candidates=self.cands, processes=2)
        self.assertFalse(result.found)
        self.assertEqual(result.attempts, len(self.cands))
        self.assertLess(result.seconds, 15.0)

    def test_stop_event_cancels_promptly(self):
        stop_event = threading.Event()

        def _trigger_stop_soon():
            time.sleep(0.3)
            stop_event.set()

        threading.Thread(target=_trigger_stop_soon, daemon=True).start()
        start = time.perf_counter()
        result = brute_force_dictionary("definitely-not-a-candidate-42", candidates=self.cands,
                                          stop_event=stop_event, processes=2)
        elapsed = time.perf_counter() - start
        self.assertFalse(result.found)
        self.assertLess(elapsed, 10.0)
        self.assertLess(result.attempts, len(self.cands))


if __name__ == "__main__":
    unittest.main()
