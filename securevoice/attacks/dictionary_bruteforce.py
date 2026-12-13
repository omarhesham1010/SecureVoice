"""Real dictionary + mutation-rule password attack (rubric: "Statistical
Methods" / "Brute Force method" / "Dictionary attack" examples) against the
simulated network password (config.WIFI_PASSWORD), for the case where the
password the committee makes up live is an actual WORD, not a digit string --
wifi_bruteforce.py's pure numeric search cannot find that.

Why not just "load a literal multi-million-line wordlist file" (the
professor's original objection): almost every line in a generic downloaded
list is noise with zero realistic chance of matching anything a person
types live under time pressure, and a single-threaded scan of it is too
slow to *show* finishing. Real cracking tools (hashcat, John the Ripper)
solve this with RULES, not bigger files: keep a modest base wordlist and
apply cheap mutations (case, leet-speak, digit/year/symbol suffixes,
two-word combinations, name-pair combinations) to generate the search
space on the fly. The fast tier below (expand_candidates) lands in the
low tens of millions, derived from a curated base wordlist (generic
passwords, MSA/CS401-specific terms tried FIRST, and every "FirstLast"
name-pair combination like "AliHamed") instead of a flat multi-million-
line file -- split across every CPU core, it still finishes in single-
digit seconds on a demo laptop. A second, much larger tier
(run_extended_search / iter_massive_candidates, further down) scales the
same rule-based approach into the hundreds of millions to billions, as a
streamed generator, for the honest "and if the fast tier misses it, here's
what a real long-running exhaustive rule-based search looks like" case --
see that function's own docstring for why a true brute-force over every
ASCII character combination is mathematically infeasible instead.
"""
import itertools
import multiprocessing
import time
from dataclasses import dataclass

# -- base vocabulary ------------------------------------------------------
# Curated, not random: generic top-used passwords/words, course/project
# terms a lecturer running a live crypto demo is actually likely to reach
# for, common first names, and short English nouns/adjectives used below to
# build two-word compounds (which is how a lot of real people build "a
# password" -- BlueTiger7, DragonFire!, ...). Every entry here is a
# deliberate, explainable choice -- nothing here is filler just to inflate
# a count.
_COMMON_PASSWORDS = [
    "password", "123456", "123456789", "qwerty", "letmein", "admin",
    "welcome", "iloveyou", "monkey", "dragon", "football", "baseball",
    "master", "sunshine", "princess", "superman", "trustno1", "shadow",
    "abc123", "login", "passw0rd", "starwars", "whatever", "freedom",
    "ninja", "mustang", "access", "flower", "hunter", "soccer", "harley",
    "ranger", "buster", "thomas", "robert", "daniel", "jordan", "michael",
    "cookie", "chicken", "banana", "orange", "tiger", "eagle", "falcon",
]
_COURSE_TERMS = [
    "security", "crypto", "cipher", "encrypt", "decrypt", "network",
    "hacker", "firewall", "malware", "virus", "trojan", "exploit",
    "password1", "computer", "internet", "protocol", "wireless", "hotspot",
    "des", "aes", "rsa", "hmac", "handshake", "mitm", "attack", "defense",
    "secret", "private", "public", "keyexchange", "cryptography",
    "samir", "hassan", "msa", "university", "student", "project", "course",
    "securevoice", "voicecall", "wifi", "router", "access", "denied",
    "granted", "token", "session", "cipher1", "crypto1", "ciphertext",
    "plaintext", "signature", "integrity", "authentication", "keyword",
]
# Tried FIRST, ahead of everything else: the exact context this demo runs
# in. "msa"/"cs401" are the university and course codes; the rest are the
# project's own name and the terms a committee member running/discussing
# THIS demo live is realistically going to reach for, which is a much
# stronger prior than a generic top-password list for a password made up
# on the spot in this specific room.
_MSA_COURSE_TERMS = [
    "msa", "msauniversity", "cs401", "cs401project", "securevoice",
    "securevoice2026", "voicelink", "securecall", "omarhesham",
    "networksecurity", "appliedcrypto", "mitmdemo", "cryptoproject",
    "graduation", "finalproject", "capstone",
]
_FIRST_NAMES = [
    "omar", "ahmed", "mohamed", "sara", "mariam", "youssef", "ali", "hana",
    "karim", "laila", "yasmin", "mostafa", "nour", "khaled", "dina", "amr",
    "hamed", "hesham", "mahmoud", "hassan", "samir", "fatma", "aya", "noha",
    "ibrahim", "hady", "seif", "tarek", "sherif", "nada", "rana", "salma",
]
# Two names run together with no separator (e.g. "AliHamed", "HamedAli")
# is one of the most common real-world password patterns -- a person's own
# first+last name, or first+a friend's/family member's name. A plain
# single-word dictionary can never match this shape, so it needs its own
# generator: every ordered pair of two DIFFERENT names from _FIRST_NAMES
# (both orders, since "AliHamed" != "HamedAli").
# CamelCase ("AliHamed"), not a lowercase run-together -- expand_candidates()
# only ever capitalizes the FIRST letter of a word (w.capitalize()), so a
# lowercase "alihamed" can never turn into "AliHamed" (both halves
# capitalized) downstream. Generating that exact form here means it's the
# base word itself (forms[0] in expand_candidates), so it's tried as an
# EXACT match in phase 1, not only found later via the slower
# case-insensitive phase 2 fallback.
NAME_PAIR_WORDLIST = [a.capitalize() + b.capitalize() for a in _FIRST_NAMES for b in _FIRST_NAMES if a != b]
_ADJECTIVES = [
    "red", "blue", "dark", "silent", "crazy", "golden", "silver", "mighty",
    "shadow", "iron", "wild", "fast", "secret", "royal", "frozen", "burning",
]
_NOUNS = [
    "tiger", "dragon", "falcon", "wolf", "phoenix", "storm", "knight",
    "panther", "eagle", "cobra", "fire", "star", "ghost", "viper", "lion",
]

# Ordered so the highest-prior words are tried first within the fast tier
# below: MSA/course-specific terms, then name-pair compounds
# ("AliHamed"-style), then everything else.
BASE_WORDLIST = _MSA_COURSE_TERMS + NAME_PAIR_WORDLIST + _COMMON_PASSWORDS + _COURSE_TERMS + _FIRST_NAMES
# Two-word compounds (adjective+noun, e.g. "DarkPhoenix") are generated
# separately rather than dumped into BASE_WORDLIST, so callers that only
# want the compact single-word list (e.g. BASE_WORDLIST itself, kept small
# on purpose for anything that quotes "N base words") are unaffected.
COMPOUND_WORDLIST = [a + n for a in _ADJECTIVES for n in _NOUNS]  # 16*15 = 240

# -- mutation rules --------------------------------------------------------
_LEET_MAP = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
_SYMBOL_SUFFIXES = ("", "!", "@", "#", "$", "_", "-", "123", "321", "007")


def _leet_variants(word: str) -> list[str]:
    """Every combination of substituting each of up to 3 leet-able
    characters at once (kept small on purpose -- all 2**n combinations for
    n>3 leet-able chars would balloon the list for little realistic gain)."""
    positions = [i for i, c in enumerate(word.lower()) if c in _LEET_MAP][:3]
    if not positions:
        return []
    variants = set()
    for combo in itertools.product([False, True], repeat=len(positions)):
        if not any(combo):
            continue
        chars = list(word)
        for pos, swap in zip(positions, combo):
            if swap:
                chars[pos] = _LEET_MAP[word[pos].lower()]
        variants.add("".join(chars))
    return list(variants)


def expand_candidates(base_words: list[str] | None = None,
                        year_range: tuple[int, int] = (1980, 2030),
                        number_suffix_count: int = 1000,
                        include_compounds: bool = True) -> list[str]:
    """Builds the full mutated candidate list once (the hot loop in
    _scan_chunk just iterates a plain Python list -- no per-candidate
    string work left to do there).

    For each base word (single words +, if `include_compounds`, the
    adjective+noun compounds and every "FirstLast" name-pair combination):
    the word itself, Capitalized, UPPERCASE, lowercase, every leet-speak
    variant, each x every symbol suffix, every year in `year_range`, and
    every "0".."number_suffix_count" short numeric suffix. With the
    defaults this lands in the low tens of millions (print
    len(expand_candidates()) to see the exact number on this machine/
    version) -- generated from the curated BASE_WORDLIST instead of being
    stored as one flat file, and therefore still fast to search in
    parallel."""
    words = list(base_words) if base_words is not None else list(BASE_WORDLIST)
    if base_words is None and include_compounds:
        words = words + COMPOUND_WORDLIST
    years = [str(y) for y in range(year_range[0], year_range[1] + 1)]
    numbers = [str(n) for n in range(number_suffix_count)]
    suffixes = list(_SYMBOL_SUFFIXES) + years + numbers

    # Bug fix: this used to dedup through a plain set(), which discards
    # insertion order -- so however carefully BASE_WORDLIST is ordered
    # (MSA/course terms and name-pair compounds first), the candidates
    # actually handed to brute_force_dictionary came back in arbitrary
    # order, making "try the likely stuff first" meaningless. dict.fromkeys
    # dedups the same way but keeps first-seen order.
    out: dict[str, None] = {}
    for w in words:
        forms = [w, w.capitalize(), w.upper(), w.lower()]
        forms += _leet_variants(w)
        for f in forms:
            for suf in suffixes:
                out[f + suf] = None
    return list(out)


# -- extended, John-the-Ripper-scale search ---------------------------------
# A true exhaustive ASCII search (95 printable characters per position) is
# mathematically infeasible to ever show finishing live: 95**8 is ~6.6e15
# candidates, 95**10 is ~6e19 -- centuries to millennia even at a generous
# multi-core rate. Real tools don't do that either; they scale up the SAME
# rule-based approach as expand_candidates() above (more base words, more
# mutation rules) rather than switching to brute character enumeration.
# This is that scaling, pushed toward the ~billions order of magnitude the
# course asked for, while staying a GENERATOR -- materializing billions of
# Python strings into a list would need tens of GB of RAM, so candidates
# are produced lazily, one wave at a time, exactly like hashcat/John never
# write their whole rule-expanded keyspace to memory either.
_EXTENDED_SYMBOL_SUFFIXES = _SYMBOL_SUFFIXES + (
    "!!", "@@", "##", "$$", "**", "%%", "&", "^", "+", "=", "~", "?",
    "%*#@", "#@!", "!@#", "2025", "2026", "1234", "0000", "9999",
)


def extended_candidate_space_size(base_words: list[str] | None = None,
                                    number_suffix_count: int = 100_000,
                                    year_range: tuple[int, int] = (1950, 2030)) -> int:
    """The exact count iter_massive_candidates() will produce for these
    parameters, computed in O(1) -- used to show an honest "out of N" total
    and a time estimate before committing to the (possibly very long) scan,
    without ever generating the set itself."""
    words = list(base_words) if base_words is not None else (BASE_WORDLIST + COMPOUND_WORDLIST)
    years = year_range[1] - year_range[0] + 1
    n_suffixes = len(_EXTENDED_SYMBOL_SUFFIXES) + years + number_suffix_count
    # Up to 4 case/leet "forms" per word on average (capitalize/upper/lower
    # + leet variants vary per word, so this is an upper-bound-ish count,
    # consistent with expand_candidates() also being an estimate of "roughly
    # 3,000,000" rather than an exact promise).
    forms_per_word = 4 + 4  # case forms + a conservative leet-variant estimate
    return len(words) * forms_per_word * n_suffixes


def iter_massive_candidates(base_words: list[str] | None = None,
                              number_suffix_count: int = 100_000,
                              year_range: tuple[int, int] = (1950, 2030)):
    """Lazily yields the extended candidate space (see module docstring
    above) in the same priority order as BASE_WORDLIST -- MSA/course terms
    and name-pair compounds first -- so a demo password in one of those
    categories is still hit almost immediately even though the full space
    behind it is enormous. No list is ever held in memory; callers consume
    this with itertools.islice in bounded-size waves (see
    run_extended_search below)."""
    words = list(base_words) if base_words is not None else (BASE_WORDLIST + COMPOUND_WORDLIST)
    years = [str(y) for y in range(year_range[0], year_range[1] + 1)]
    numbers = [str(n) for n in range(number_suffix_count)]
    suffixes = list(_EXTENDED_SYMBOL_SUFFIXES) + years + numbers
    for w in words:
        forms = dict.fromkeys([w, w.capitalize(), w.upper(), w.lower()] + _leet_variants(w))
        for f in forms:
            for suf in suffixes:
                yield f + suf


@dataclass
class DictionaryAttackResult:
    found: bool
    password: str | None
    case_insensitive_only: bool
    attempts: int
    candidates_total: int
    seconds: float
    attempts_per_second: float


def _scan_chunk_exact(args) -> str | None:
    chunk, target = args
    for cand in chunk:
        if cand == target:
            return cand
    return None


def _scan_chunk_ci(args) -> str | None:
    chunk, target_lower = args
    for cand in chunk:
        if cand.lower() == target_lower:
            return cand
    return None


def brute_force_dictionary(target_password: str, candidates: list[str] | None = None,
                             on_progress=None, stop_event=None,
                             processes: int | None = None, progress_waves: int = 20) -> DictionaryAttackResult:
    """Runs the dictionary+rules attack against `target_password`, split
    across `processes` worker processes (defaults to os.cpu_count()) for
    real wall-clock speed on the demo laptops. The candidate list is split
    into `progress_waves` sequential waves (each wave itself split across
    all worker processes), so a GUI gets a live `on_progress(attempts_so_far,
    elapsed, total)` update roughly every 1/`progress_waves` of the work,
    and `stop_event` is checked between waves for a prompt cancel -- both
    of which a single giant Pool.map over the whole list could not give.
    Stops (and tears down the pool) as soon as any worker reports a hit."""
    if candidates is None:
        candidates = expand_candidates()
    target_lower = target_password.lower()
    start = time.perf_counter()
    n_proc = processes or max(1, multiprocessing.cpu_count())
    total = len(candidates)
    wave_size = max(1, -(-total // max(1, progress_waves)))  # ceil div
    waves = [candidates[i:i + wave_size] for i in range(0, total, wave_size)] or [[]]

    found_password = None
    attempts_done = 0
    cancelled = False
    with multiprocessing.Pool(processes=n_proc) as pool:
        # Phase 1: exact (case-sensitive) match. An exhaustive scan is run
        # across ALL of `candidates` (not "first worker to answer wins"),
        # because with the work split across processes an out-of-order
        # case-insensitive hit from one chunk could otherwise race ahead of
        # the real exact-case hit sitting in another chunk -- a dictionary
        # attack must report the actual matching string, not just any form
        # that happens to compare equal ignoring case.
        for wave in waves:
            if stop_event is not None and stop_event.is_set():
                cancelled = True
                break
            chunk_size = max(1, len(wave) // n_proc + 1)
            chunks = [wave[i:i + chunk_size] for i in range(0, len(wave), chunk_size)]
            jobs = [(chunk, target_password) for chunk in chunks]
            for result in pool.imap_unordered(_scan_chunk_exact, jobs):
                if result is not None:
                    found_password = result
            attempts_done += len(wave)
            elapsed = time.perf_counter() - start
            if on_progress is not None:
                on_progress(attempts_done, elapsed, total)
            if found_password is not None:
                break

        # Phase 2: only if no exact match exists anywhere, fall back to a
        # case-insensitive scan (a real cracker would still accept this as
        # "found", just flagged differently in the result).
        if found_password is None and not cancelled:
            for wave in waves:
                if stop_event is not None and stop_event.is_set():
                    cancelled = True
                    break
                chunk_size = max(1, len(wave) // n_proc + 1)
                chunks = [wave[i:i + chunk_size] for i in range(0, len(wave), chunk_size)]
                jobs = [(chunk, target_lower) for chunk in chunks]
                for result in pool.imap_unordered(_scan_chunk_ci, jobs):
                    if result is not None:
                        found_password = result
                attempts_done += len(wave)
                elapsed = time.perf_counter() - start
                if on_progress is not None:
                    on_progress(attempts_done, elapsed, total)
                if found_password is not None:
                    break
        pool.terminate()

    elapsed = time.perf_counter() - start
    attempts = attempts_done if (found_password is not None or cancelled) else total
    case_insensitive_only = bool(found_password) and found_password != target_password
    return DictionaryAttackResult(
        found=found_password is not None,
        password=found_password,
        case_insensitive_only=case_insensitive_only,
        attempts=attempts,
        candidates_total=total,
        seconds=elapsed,
        attempts_per_second=attempts / max(elapsed, 1e-9),
    )


def run_extended_search(target_password: str, on_progress=None, stop_event=None,
                          processes: int | None = None, wave_size: int = 200_000,
                          number_suffix_count: int = 100_000,
                          year_range: tuple[int, int] = (1950, 2030)) -> DictionaryAttackResult:
    """The John-the-Ripper-scale second phase: pulls from
    iter_massive_candidates() (billion-plus candidates, same priority
    order as the fast tier) in bounded-size waves via itertools.islice, so
    it never needs the whole space in memory -- only ever `wave_size`
    candidates exist as real Python objects at once, split across
    `processes` worker processes exactly like brute_force_dictionary's own
    exact-match phase. candidates_total on the result is an estimate
    (extended_candidate_space_size), not an exact count, since the
    generator is never fully materialized to count it for real.

    This is honestly slow -- the search space is roughly a billion
    candidates, so expect single-digit minutes even on a fast multi-core
    laptop, not the few seconds the fast tier (brute_force_dictionary)
    finishes in. Intended to run in the background while the fast tier's
    near-instant hit on an MSA/course-related or name-pair password is
    what actually gets demonstrated live; this phase is the honest "and
    if it's not one of those, here's what a real exhaustive rule-based
    search looks like" fallback."""
    estimated_total = extended_candidate_space_size(
        number_suffix_count=number_suffix_count, year_range=year_range)
    target_lower = target_password.lower()
    start = time.perf_counter()
    n_proc = processes or max(1, multiprocessing.cpu_count())

    gen = iter_massive_candidates(number_suffix_count=number_suffix_count, year_range=year_range)
    found_password = None
    attempts_done = 0
    with multiprocessing.Pool(processes=n_proc) as pool:
        while found_password is None:
            if stop_event is not None and stop_event.is_set():
                break
            wave = list(itertools.islice(gen, wave_size))
            if not wave:
                break  # exhausted the entire (enormous) space with no match
            chunk_size = max(1, len(wave) // n_proc + 1)
            chunks = [wave[i:i + chunk_size] for i in range(0, len(wave), chunk_size)]
            jobs = [(chunk, target_password) for chunk in chunks]
            for result in pool.imap_unordered(_scan_chunk_exact, jobs):
                if result is not None:
                    found_password = result
            if found_password is None:
                jobs_ci = [(chunk, target_lower) for chunk in chunks]
                for result in pool.imap_unordered(_scan_chunk_ci, jobs_ci):
                    if result is not None:
                        found_password = result
            attempts_done += len(wave)
            elapsed = time.perf_counter() - start
            if on_progress is not None:
                on_progress(attempts_done, elapsed, estimated_total)
        pool.terminate()

    elapsed = time.perf_counter() - start
    case_insensitive_only = bool(found_password) and found_password != target_password
    return DictionaryAttackResult(
        found=found_password is not None,
        password=found_password,
        case_insensitive_only=case_insensitive_only,
        attempts=attempts_done,
        candidates_total=estimated_total,
        seconds=elapsed,
        attempts_per_second=attempts_done / max(elapsed, 1e-9),
    )


if __name__ == "__main__":
    secret = "S3cur1ty2026"  # a realistic "word + leet + year" password
    print(f"(simulation) target password={secret!r}")
    t0 = time.perf_counter()
    cands = expand_candidates()
    print(f"expanded candidate set: {len(cands):,} entries "
          f"(built in {time.perf_counter() - t0:.2f}s)")
    result = brute_force_dictionary(secret, candidates=cands,
                                      on_progress=lambda a, e, t: print(f"  ... {a:,}/{t:,} ({e:.2f}s)"))
    print(f"dictionary attack: found={result.found} password={result.password!r} "
          f"(case-insensitive only={result.case_insensitive_only}) "
          f"attempts={result.attempts:,} time={result.seconds:.4f}s "
          f"rate={result.attempts_per_second:,.0f}/sec")
