"""Unit tests for the Wi-Fi password brute-force demo (rubric requirement 2)."""
import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.attacks.wifi_bruteforce import brute_force_wifi_password


class TestWifiBruteForce(unittest.TestCase):
    def test_finds_known_password_in_small_space_quickly(self):
        target = "00001234"
        result = brute_force_wifi_password(target_password=target, max_space=10 ** 8)
        self.assertTrue(result.found)
        self.assertEqual(result.password, target)
        self.assertLess(result.seconds, 5.0)

    def test_finds_known_password_in_reduced_space(self):
        target = "0042"
        result = brute_force_wifi_password(target_password=target, max_space=10 ** 4)
        self.assertTrue(result.found)
        self.assertEqual(result.password, target)

    def test_returns_not_found_when_target_outside_space(self):
        result = brute_force_wifi_password(target_password="9999", max_space=10 ** 2)
        self.assertFalse(result.found)
        self.assertIsNone(result.password)
        self.assertEqual(result.attempts, 10 ** 2)

    def test_on_progress_callback_fires(self):
        calls = []
        brute_force_wifi_password(target_password="0005000000", max_space=10 ** 7,
                                   on_progress=lambda a, e, c: calls.append((a, e, c)))
        self.assertGreater(len(calls), 0)

    def test_stop_event_cancels_promptly(self):
        stop_event = threading.Event()

        def _trigger_stop_soon():
            time.sleep(0.5)
            stop_event.set()

        threading.Thread(target=_trigger_stop_soon, daemon=True).start()
        start = time.perf_counter()
        # Full 10**8 space with an unreachable target -- would otherwise run to completion.
        result = brute_force_wifi_password(target_password="99999999", max_space=10 ** 8,
                                            stop_event=stop_event)
        elapsed = time.perf_counter() - start
        self.assertFalse(result.found)
        self.assertLess(elapsed, 5.0, "stop_event cancellation should be prompt")
        self.assertLess(result.attempts, 10 ** 8)


if __name__ == "__main__":
    unittest.main()
