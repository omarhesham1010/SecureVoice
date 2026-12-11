"""Five classical ciphers from the rubric's example list, kept separate
from the core voice pipeline (DES/AES/RSA/HMAC, in layered.py) on purpose:
the project's *required* "3 algorithms in sequential layers" are DES,
AES and RSA (see layered.py's module docstring) -- these five are extra
breadth, exercised through the GUI's "Classical Ciphers Lab" tab and used
for one more passive-attack demonstration (frequency analysis against
monoalphabetic substitution, the rubric's "Statistical Methods" example).

Every cipher here is letters-only (A-Z): input is uppercased and every
non-letter character is stripped before encrypting, which is the normal
textbook convention for these five ciphers and keeps the implementations
simple and easy to hand-check.
"""
import re
from collections import Counter
from dataclasses import dataclass
from math import gcd

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# English letter frequencies (%), most common first -- used only for the
# frequency-analysis cryptanalysis helper at the bottom of this file.
ENGLISH_FREQ_ORDER = "ETAOINSHRDLCUMWFGYPBVKJXQZ"


def _clean(text: str) -> str:
    return re.sub(r"[^A-Z]", "", text.upper())


# --------------------------------------------------------------------- #
# 1. Affine Cipher:  E(x) = (a*x + b) mod 26,  D(y) = a^-1 * (y - b) mod 26
# --------------------------------------------------------------------- #

def _mod_inverse(a: int, m: int = 26) -> int:
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"{a} has no inverse mod {m} (gcd(a, 26) must be 1)")


def affine_encrypt(plaintext: str, a: int, b: int) -> str:
    if gcd(a, 26) != 1:
        raise ValueError(f"a={a} is not coprime with 26 -- the cipher would not be reversible")
    return "".join(ALPHABET[(a * ALPHABET.index(c) + b) % 26] for c in _clean(plaintext))


def affine_decrypt(ciphertext: str, a: int, b: int) -> str:
    a_inv = _mod_inverse(a)
    return "".join(ALPHABET[(a_inv * (ALPHABET.index(c) - b)) % 26] for c in _clean(ciphertext))


# --------------------------------------------------------------------- #
# 2. Monoalphabetic Substitution Cipher: a fixed permutation of A-Z
# --------------------------------------------------------------------- #

def monoalphabetic_encrypt(plaintext: str, key_alphabet: str) -> str:
    key_alphabet = _clean(key_alphabet)
    if sorted(key_alphabet) != list(ALPHABET):
        raise ValueError("key must be a permutation of all 26 letters A-Z")
    table = str.maketrans(ALPHABET, key_alphabet)
    return _clean(plaintext).translate(table)


def monoalphabetic_decrypt(ciphertext: str, key_alphabet: str) -> str:
    key_alphabet = _clean(key_alphabet)
    if sorted(key_alphabet) != list(ALPHABET):
        raise ValueError("key must be a permutation of all 26 letters A-Z")
    table = str.maketrans(key_alphabet, ALPHABET)
    return _clean(ciphertext).translate(table)


def frequency_analysis(ciphertext: str) -> list[tuple[str, int]]:
    """Passive cryptanalysis helper (rubric: "Statistical Methods"):
    counts each letter in the ciphertext and sorts most-to-least frequent.
    Against a real monoalphabetic cipher on enough English text, this list
    lines up closely with ENGLISH_FREQ_ORDER, which is exactly how a human
    cryptanalyst starts guessing the substitution (E is almost always the
    most frequent letter, etc.) without ever needing the key."""
    counts = Counter(_clean(ciphertext))
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


# --------------------------------------------------------------------- #
# 3. Playfair Cipher
# --------------------------------------------------------------------- #

def _playfair_grid(key: str) -> list[str]:
    key = _clean(key).replace("J", "I")
    seen = []
    for c in key + ALPHABET.replace("J", ""):
        if c not in seen:
            seen.append(c)
    return seen  # 25 letters, row-major 5x5


def _playfair_pairs(plaintext: str) -> list[str]:
    text = _clean(plaintext).replace("J", "I")
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i + 1] if i + 1 < len(text) else "X"
        if a == b:
            filler = "Q" if a == "X" else "X"
            pairs.append(a + filler)
            i += 1
        else:
            pairs.append(a + b)
            i += 2
    if pairs and len(pairs[-1]) == 1:  # odd total length: pad the last letter
        pairs[-1] += "X"
    return pairs


def _playfair_transform(pairs: list[str], grid: list[str], shift: int) -> str:
    out = []
    for a, b in pairs:
        ra, ca = divmod(grid.index(a), 5)
        rb, cb = divmod(grid.index(b), 5)
        if ra == rb:
            out.append(grid[ra * 5 + (ca + shift) % 5])
            out.append(grid[rb * 5 + (cb + shift) % 5])
        elif ca == cb:
            out.append(grid[((ra + shift) % 5) * 5 + ca])
            out.append(grid[((rb + shift) % 5) * 5 + cb])
        else:                           # rectangle rule (its own inverse)
            out.append(grid[ra * 5 + cb])
            out.append(grid[rb * 5 + ca])
    return "".join(out)


def playfair_encrypt(plaintext: str, key: str) -> str:
    grid = _playfair_grid(key)
    pairs = _playfair_pairs(plaintext)
    return _playfair_transform(pairs, grid, shift=+1)


def playfair_decrypt(ciphertext: str, key: str) -> str:
    grid = _playfair_grid(key)
    text = _clean(ciphertext)
    pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
    return _playfair_transform(pairs, grid, shift=-1)


# --------------------------------------------------------------------- #
# 4. Row (Columnar) Transposition Cipher
# --------------------------------------------------------------------- #

def _column_order(key: str) -> list[int]:
    """key is a short digit string, e.g. "4312" -> reading order of the
    columns is the digits sorted ascending: column labelled '1' is read
    first, then '2', etc. -- the standard textbook row-transposition key."""
    if not key.isdigit():
        raise ValueError("row-transposition key must be a digit string, e.g. '4312567'")
    digits = [int(d) for d in key]
    if sorted(digits) != list(range(1, len(digits) + 1)):
        raise ValueError("key digits must be a permutation of 1..len(key), e.g. '4312'")
    return digits


def row_transposition_encrypt(plaintext: str, key: str, filler: str = "X") -> str:
    digits = _column_order(key)
    ncols = len(digits)
    text = _clean(plaintext)
    if len(text) % ncols != 0:
        text += filler * (ncols - len(text) % ncols)
    rows = [text[i:i + ncols] for i in range(0, len(text), ncols)]
    out = []
    for col_label in range(1, ncols + 1):
        col_index = digits.index(col_label)
        out.append("".join(row[col_index] for row in rows))
    return "".join(out)


def row_transposition_decrypt(ciphertext: str, key: str) -> str:
    digits = _column_order(key)
    ncols = len(digits)
    text = _clean(ciphertext)
    if ncols == 0 or len(text) % ncols != 0:
        raise ValueError(f"ciphertext length ({len(text)}) is not a multiple of the key length "
                          f"({ncols}) -- it was not encrypted with this key, or is truncated/corrupted")
    nrows = len(text) // ncols
    columns = [text[i * nrows:(i + 1) * nrows] for i in range(ncols)]
    grid = [""] * ncols
    for col_label in range(1, ncols + 1):
        col_index = digits.index(col_label)
        grid[col_index] = columns[col_label - 1]
    rows = ["".join(grid[c][r] for c in range(ncols)) for r in range(nrows)]
    return "".join(rows)


# --------------------------------------------------------------------- #
# 5. Autokey Cipher (polyalphabetic): key = keyword + the plaintext itself
# --------------------------------------------------------------------- #

def autokey_encrypt(plaintext: str, keyword: str) -> str:
    text = _clean(plaintext)
    keyword = _clean(keyword)
    if not keyword:
        raise ValueError("Autokey keyword must contain at least one letter A-Z")
    keystream = (keyword + text)[: len(text)]
    return "".join(
        ALPHABET[(ALPHABET.index(p) + ALPHABET.index(k)) % 26]
        for p, k in zip(text, keystream)
    )


def autokey_decrypt(ciphertext: str, keyword: str) -> str:
    text = _clean(ciphertext)
    keyword = _clean(keyword)
    if not keyword:
        raise ValueError("Autokey keyword must contain at least one letter A-Z")
    plain = []
    keystream = list(keyword)
    for i, c in enumerate(text):
        k = keystream[i]
        p = ALPHABET[(ALPHABET.index(c) - ALPHABET.index(k)) % 26]
        plain.append(p)
        keystream.append(p)   # the newly recovered plaintext letter extends the key
    return "".join(plain)


@dataclass
class ClassicalCipher:
    """Small registry so the GUI can offer a dropdown without an if/elif
    ladder, and so a future 6th cipher is a one-line addition here."""
    key_label: str
    encrypt: callable
    decrypt: callable
    example_key: str


CLASSICAL_CIPHERS: dict[str, ClassicalCipher] = {
    "Affine": ClassicalCipher(
        "key as 'a,b' e.g. 5,8 (a must be coprime with 26)",
        lambda text, key: affine_encrypt(text, *[int(x) for x in key.split(",")]),
        lambda text, key: affine_decrypt(text, *[int(x) for x in key.split(",")]),
        "5,8",
    ),
    "Monoalphabetic Substitution": ClassicalCipher(
        "key = a 26-letter permutation of A-Z",
        monoalphabetic_encrypt, monoalphabetic_decrypt,
        "QWERTYUIOPASDFGHJKLZXCVBNM",
    ),
    "Playfair": ClassicalCipher(
        "key = any keyword, e.g. MONARCHY",
        playfair_encrypt, playfair_decrypt,
        "MONARCHY",
    ),
    "Row Transposition": ClassicalCipher(
        "key = digit permutation, e.g. 4312",
        row_transposition_encrypt, row_transposition_decrypt,
        "4312",
    ),
    "Autokey (polyalphabetic)": ClassicalCipher(
        "key = a short keyword, e.g. DECEPTIVE",
        autokey_encrypt, autokey_decrypt,
        "DECEPTIVE",
    ),
}
