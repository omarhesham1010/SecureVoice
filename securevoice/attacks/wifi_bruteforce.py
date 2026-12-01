"""Brute-force demo against the simulated "network password" (rubric: the
attacker must attack the sender's and the receiver's networks by guessing
the network password using a brute-force method, without being told the
devices' IPs beforehand).

A real Wi-Fi network is protected by WPA2/WPA3, whose actual attack surface
is a captured 4-way handshake (or PMKID) cracked offline with a GPU and a
wordlist/mask (hashcat, aircrack-ng) -- a completely different, much slower,
hardware-dependent attack that is out of scope for a classroom project and
cannot be meaningfully *shown finishing* in front of a committee.

Exactly like attacks/bruteforce.py's weak PIN demo, we simplify: the
simulated network's password (config.WIFI_PASSWORD) is a fixed-length
numeric string (config.WIFI_PASSWORD_DIGITS digits, zero-padded), and
"joining the network" is modeled as a plain string comparison -- no WPA
handshake, no hashing, no real 802.11 frames. This keeps the two claims
separate, exactly as the paper must report them:
  - "we brute-forced the demo's simulated 8-digit numeric network password
    in <time>" -- true, and actually demonstrated live.
  - never "we cracked WPA2" -- that is a different attack this code does
    not perform.

The search space (10**8 = 100,000,000 candidates) is large enough that an
average-case search (expected ~half the space) still needs a fast inner
loop to finish in a demo-reasonable time, so the hot loop here is kept as
minimal as possible (no object allocation beyond the zero-padded string
itself).
"""
import time
from dataclasses import dataclass

from securevoice.config import WIFI_PASSWORD, WIFI_PASSWORD_SPACE


@dataclass
class WifiBruteForceResult:
    found: bool
    password: str | None
    attempts: int
    seconds: float
    attempts_per_second: float


def brute_force_wifi_password(target_password: str = WIFI_PASSWORD,
                                max_space: int = WIFI_PASSWORD_SPACE,
                                on_progress=None, stop_event=None) -> WifiBruteForceResult:
    """Tries every zero-padded numeric candidate "00000000".."99999999" (or
    however many digits `max_space` implies) in order, comparing it directly
    against `target_password`. Calls `on_progress(attempts, elapsed_seconds,
    current_candidate)` roughly every 200,000 attempts (if given) so a GUI
    can show live progress without being flooded with callbacks, and checks
    `stop_event.is_set()` at the same cadence (if given) to allow prompt
    cancellation of a long-running search."""
    digits = len(str(max_space - 1))
    start = time.perf_counter()
    progress_every = 200_000
    for i in range(max_space):
        candidate = str(i).zfill(digits)
        if candidate == target_password:
            elapsed = time.perf_counter() - start
            attempts = i + 1
            return WifiBruteForceResult(True, candidate, attempts, elapsed,
                                         attempts / max(elapsed, 1e-9))
        if i % progress_every == 0:
            elapsed = time.perf_counter() - start
            if on_progress is not None:
                on_progress(i + 1, elapsed, candidate)
            if stop_event is not None and stop_event.is_set():
                return WifiBruteForceResult(False, None, i + 1, elapsed,
                                             (i + 1) / max(elapsed, 1e-9))
    elapsed = time.perf_counter() - start
    return WifiBruteForceResult(False, None, max_space, elapsed,
                                 max_space / max(elapsed, 1e-9))


if __name__ == "__main__":
    # Self-contained demo: brute force a known password over the full space.
    secret = WIFI_PASSWORD
    print(f"(simulation) target network password={secret!r}, search space=10**{len(secret)}")
    result = brute_force_wifi_password(secret)
    print(f"brute force: found={result.found} password={result.password!r} "
          f"attempts={result.attempts} time={result.seconds:.4f}s "
          f"rate={result.attempts_per_second:,.0f} attempts/sec")
