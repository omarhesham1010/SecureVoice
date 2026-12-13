"""Brute-force / statistical cryptanalysis demo against the insecure-mode
DES key (rubric: "Statistical Methods" / "Brute Force method" examples).

Real DES has a 56-bit key -- 2**56 ~= 7.2e16 possibilities, far too many
to exhaustively try live in front of a committee. Our insecure mode
deliberately derives the DES key from a short numeric PIN
(securevoice.crypto.kdf.derive_weak_des_key), shrinking the *effective*
search space to 10**WEAK_PIN_DIGITS so the attack can actually be *shown*
finishing. The honest extrapolation to the real algorithm is done in
estimate_real_des_time() below and is exactly what should be quoted in
the paper/slides -- never claim "we broke DES", claim "we broke our
demo's weak PIN-derived key in <time>, and the same code at full DES-56
speed would take <extrapolated time>".

The attacker model: a known-plaintext attack. We assume (realistically,
since the voice protocol always starts a message the same way after a
short silence) that the attacker knows a few bytes of the plaintext that
should come out of the *DES* layer once the *AES* layer is peeled off --
i.e. this models an attacker who has already broken layer 2 (AES) or is
attacking a capture where only DES protects the data, and is checking
each candidate key by seeing whether decryption reproduces those known
bytes. This isolates "how weak is a 4-digit PIN as a key" from "how weak
is 56-bit DES", which is exactly the two separate claims the report makes.
"""
import time
from dataclasses import dataclass

from Crypto.Cipher import DES

from securevoice.config import WEAK_PIN_DIGITS, WEAK_PIN_SPACE
from securevoice.crypto.kdf import derive_weak_des_key


@dataclass
class BruteForceResult:
    found: bool
    pin: str | None
    attempts: int
    seconds: float
    keys_per_second: float


def brute_force_weak_pin(ciphertext_block: bytes, known_plaintext_prefix: bytes,
                          max_pin: int = WEAK_PIN_SPACE, verify=None) -> BruteForceResult:
    """Tries every PIN "0000".."9999" (or however many digits are
    configured), decrypting `ciphertext_block` (one raw DES-ECB block, 8
    bytes) with the PIN-derived key and checking whether the result starts
    with `known_plaintext_prefix`. Returns as soon as it finds a match.

    `known_plaintext_prefix` is deliberately short (2 bytes of leading
    silence elsewhere in this project) -- but 2 bytes only rules out 1 in
    65536 wrong keys, so across a 10**WEAK_PIN_DIGITS search it is
    genuinely expected, not a bug, that some WRONG pin earlier in the
    search also happens to produce those same 2 bytes by pure chance (with
    WEAK_PIN_DIGITS=4 and the real PIN landing around the middle of the
    space, roughly a 1-in-13 chance per run). Pass `verify` -- a
    `pin -> bool` callback that actually decrypts the real ciphertext and
    checks it comes out valid -- to reject that kind of false positive and
    keep searching instead of returning it as if it were correct. Without
    `verify`, a caller that only has 2 bytes of real confidence in the
    result should treat `found=True` as "a candidate", not a certainty."""
    start = time.perf_counter()
    attempts = 0
    for i in range(max_pin):
        pin = str(i).zfill(WEAK_PIN_DIGITS)
        key = derive_weak_des_key(pin)
        attempts += 1
        try:
            candidate = DES.new(key, DES.MODE_ECB).decrypt(ciphertext_block)
        except ValueError:
            continue
        if candidate.startswith(known_plaintext_prefix):
            if verify is not None and not verify(pin):
                continue  # 2-byte prefix matched by chance; keep searching
            elapsed = time.perf_counter() - start
            return BruteForceResult(True, pin, attempts, elapsed, attempts / max(elapsed, 1e-9))
    elapsed = time.perf_counter() - start
    return BruteForceResult(False, None, attempts, elapsed, attempts / max(elapsed, 1e-9))


def estimate_real_des_time(keys_per_second: float) -> dict:
    """Extrapolates a measured keys/second rate (from brute_force_weak_pin)
    to a full exhaustive search of real DES's 2**56 keyspace, both for a
    single CPU core (this script) and for a rough "many machines" figure
    that is often quoted for the historical 1998 EFF "Deep Crack" machine
    (~90 billion keys/sec) for comparison in the paper."""
    real_keyspace = 2 ** 56
    single_core_seconds = real_keyspace / max(keys_per_second, 1e-9)
    deep_crack_keys_per_sec = 9e10
    deep_crack_seconds = real_keyspace / deep_crack_keys_per_sec
    return {
        "real_des_keyspace": real_keyspace,
        "single_core_seconds": single_core_seconds,
        "single_core_years": single_core_seconds / (365.25 * 24 * 3600),
        "deep_crack_seconds": deep_crack_seconds,
        "deep_crack_hours": deep_crack_seconds / 3600,
    }


if __name__ == "__main__":
    # Self-contained demo: build a ciphertext with a known PIN, then crack it.
    secret_pin = "4821"
    plaintext_block = b"VOICEMSG"  # exactly 8 bytes = 1 DES block
    key = derive_weak_des_key(secret_pin)
    ct = DES.new(key, DES.MODE_ECB).encrypt(plaintext_block)

    print(f"(simulation) sender used PIN={secret_pin!r}, DES-ECB ciphertext={ct.hex()}")
    result = brute_force_weak_pin(ct, known_plaintext_prefix=b"VOICE")
    print(f"brute force: found={result.found} pin={result.pin!r} "
          f"attempts={result.attempts} time={result.seconds:.4f}s "
          f"rate={result.keys_per_second:,.0f} keys/sec")

    extrap = estimate_real_des_time(result.keys_per_second)
    print(f"\nextrapolated to real DES (2**56 keys) at this rate:")
    print(f"  single core: {extrap['single_core_seconds']:.3e} s "
          f"(~{extrap['single_core_years']:.2e} years)")
    print(f"  1998 EFF 'Deep Crack' rate (9e10 keys/sec): {extrap['deep_crack_hours']:.2f} hours")
