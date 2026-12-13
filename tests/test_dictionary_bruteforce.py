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
    brute_force_dictionary, expand_candidates, run_extended_search,
    iter_massive_candidates, extended_candidate_space_size, BASE_WORDLIST,
)


class TestDictionaryBruteForce(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cands = expand_candidates()

    def test_expand_candidates_lands_in_the_tens_of_millions(self):
        # BASE_WORDLIST includes NAME_PAIR_WORDLIST (every ordered pair of
        # two different first names, e.g. "AliHamed") on top of the
        # original ~550 generic words, so the derived candidate count is
        # bigger than the original "~3,000,000-line file" comparison --
        # still small enough to expand + scan in single-digit seconds.
        self.assertGreater(len(self.cands), 10_000_000)
        self.assertLess(len(self.cands), 25_000_000)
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

    def test_full_scan_finishes_within_a_demo_timeframe(self):
        result = brute_force_dictionary("definitely-not-a-candidate-42", candidates=self.cands, processes=2)
        self.assertFalse(result.found)
        self.assertEqual(result.attempts, len(self.cands))
        self.assertLess(result.seconds, 20.0)

    def test_finds_name_pair_compound_exact_camelcase(self):
        # "AliHamed" (both names capitalized) must be an EXACT-match
        # candidate, not only found via the slower case-insensitive
        # fallback -- see NAME_PAIR_WORDLIST's own comment for why a
        # lowercase "alihamed" can never produce this via .capitalize().
        result = brute_force_dictionary("AliHamed", candidates=self.cands, processes=2)
        self.assertTrue(result.found)
        self.assertEqual(result.password, "AliHamed")
        self.assertFalse(result.case_insensitive_only)

    def test_msa_course_term_is_tried_first(self):
        # _MSA_COURSE_TERMS is the first thing in BASE_WORDLIST, and
        # expand_candidates() now preserves insertion order (dict.fromkeys,
        # not a plain set()) -- so an MSA/course term's actual position in
        # the candidate list must be near the very front. (brute_force_
        # dictionary's own `attempts` is reported per-wave, not per-
        # candidate, so it's too coarse-grained to assert this on directly.)
        self.assertLess(self.cands.index("msa"), 1000,
                         "an MSA/course term should sit near the very front of the candidate list")
        result = brute_force_dictionary("msa", candidates=self.cands, processes=2)
        self.assertTrue(result.found)
        self.assertEqual(result.password, "msa")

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


class TestExtendedSearch(unittest.TestCase):
    """The John-the-Ripper-scale second phase (run_extended_search /
    iter_massive_candidates): a true exhaustive full-ASCII search over
    8-10 character passwords is mathematically infeasible to ever finish
    (95**8 is on the order of 10**15 candidates), so this scales the SAME
    rule-based approach as the fast tier instead, toward the billions. It
    must never materialize that space into a list -- these tests use tiny
    number_suffix_count/year_range so they still run in a couple of
    seconds, not an attempt to actually scan billions in CI."""

    def test_iter_massive_candidates_is_lazy_not_a_list(self):
        gen = iter_massive_candidates(number_suffix_count=5, year_range=(2026, 2026))
        self.assertTrue(hasattr(gen, "__next__"), "must be a generator, not a materialized list")
        first = next(gen)
        self.assertIsInstance(first, str)

    def test_extended_candidate_space_size_is_a_cheap_estimate(self):
        # Must be computable without ever constructing the generator's
        # output -- this is what lets the GUI show "out of ~N" and a time
        # estimate before committing to a scan that could take minutes.
        size = extended_candidate_space_size(number_suffix_count=100_000, year_range=(1950, 2030))
        self.assertGreater(size, 100_000_000,
                            "the whole point of this tier is to land in the hundreds of millions / billions")

    def test_run_extended_search_finds_an_msa_term_almost_immediately(self):
        # "msa" is the very first base word, so even at a tiny scale this
        # must be found in the first wave.
        result = run_extended_search("msa123", processes=2, number_suffix_count=200,
                                       year_range=(2020, 2021), wave_size=50_000)
        self.assertTrue(result.found)
        self.assertEqual(result.password, "msa123")

    def test_run_extended_search_reports_not_found_when_genuinely_absent(self):
        result = run_extended_search("definitely-not-in-the-extended-space-either-42",
                                       processes=2, number_suffix_count=50, year_range=(2026, 2026),
                                       wave_size=10_000)
        self.assertFalse(result.found)
        self.assertIsNone(result.password)

    def test_run_extended_search_stop_event_cancels_promptly(self):
        stop_event = threading.Event()

        def _trigger_stop_soon():
            time.sleep(0.2)
            stop_event.set()

        threading.Thread(target=_trigger_stop_soon, daemon=True).start()
        start = time.perf_counter()
        result = run_extended_search("definitely-not-a-candidate-either-42", processes=2,
                                       number_suffix_count=2_000_000, year_range=(1950, 2030),
                                       stop_event=stop_event, wave_size=50_000)
        elapsed = time.perf_counter() - start
        self.assertFalse(result.found)
        self.assertLess(elapsed, 10.0)


if __name__ == "__main__":
    unittest.main()
