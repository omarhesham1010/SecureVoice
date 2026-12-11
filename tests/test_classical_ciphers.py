"""Unit tests, Part 4: the five bonus classical ciphers
(securevoice/crypto/classical.py). These are extra breadth on top of the
project's three required algorithms (DES, AES, RSA) -- see that module's
docstring."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.crypto import classical as c


class TestAffine(unittest.TestCase):
    def test_roundtrip(self):
        pt = "AFFINECIPHERDEMO"
        ct = c.affine_encrypt(pt, 5, 8)
        self.assertEqual(c.affine_decrypt(ct, 5, 8), pt)

    def test_rejects_non_coprime_a(self):
        with self.assertRaises(ValueError):
            c.affine_encrypt("TEST", 4, 1)   # gcd(4, 26) = 2, not invertible

    def test_known_single_letter(self):
        # E(x) = 5x + 8 mod 26. 'A' = 0 -> (5*0+8) mod 26 = 8 -> 'I'.
        self.assertEqual(c.affine_encrypt("A", 5, 8), "I")


class TestMonoalphabetic(unittest.TestCase):
    KEY = "QWERTYUIOPASDFGHJKLZXCVBNM"

    def test_roundtrip(self):
        pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
        ct = c.monoalphabetic_encrypt(pt, self.KEY)
        self.assertEqual(c.monoalphabetic_decrypt(ct, self.KEY), pt)

    def test_rejects_non_permutation_key(self):
        with self.assertRaises(ValueError):
            c.monoalphabetic_encrypt("TEST", "ABCDEF")  # not all 26 letters

    def test_frequency_analysis_ranks_most_common_letter_first(self):
        # 'E' appears far more than any other letter in this sample.
        ct = c.monoalphabetic_encrypt("EEEEEEEEEE" + "ABCDEFGHIJ", self.KEY)
        ranked = c.frequency_analysis(ct)
        most_common_cipher_letter = ranked[0][0]
        expected = self.KEY[c.ALPHABET.index("E")]
        self.assertEqual(most_common_cipher_letter, expected)

    def test_decrypt_rejects_non_permutation_key(self):
        # decrypt must validate the key too (not just encrypt) -- a
        # malformed/short key must raise, not silently mistranslate.
        with self.assertRaises(ValueError):
            c.monoalphabetic_decrypt("TEST", "ABCDEF")


class TestPlayfair(unittest.TestCase):
    KEY = "PLAYFAIR EXAMPLE"

    def test_hand_checked_pair_same_row(self):
        # Grid row 1 is P L A Y F. 'A' is column 2, 'Y' is column 3 (same
        # row) -> each shifts one column to the right: A->Y, Y->F.
        grid = c._playfair_grid(self.KEY)
        self.assertEqual(grid[:5], list("PLAYF"))
        self.assertEqual(c._playfair_transform(["AY"], grid, +1), "YF")

    def test_classic_textbook_example(self):
        # The standard Playfair worked example (key "PLAYFAIR EXAMPLE"):
        # "HIDETHEGOLDINTHETREESTUMP" -> the repeated E in "...TREE..."
        # gets an inserted filler ("TREXES"), which is the defining,
        # well-known quirk of this exact example.
        ct = c.playfair_encrypt("HIDETHEGOLDINTHETREESTUMP", self.KEY)
        pt = c.playfair_decrypt(ct, self.KEY)
        self.assertEqual(pt, "HIDETHEGOLDINTHETREXESTUMP")  # filler-expanded plaintext
        self.assertEqual(len(ct), len(pt))

    def test_roundtrip_with_repeated_letters_and_odd_length(self):
        pt = "BALLOON"  # has a repeated 'L' pair and odd total length
        ct = c.playfair_encrypt(pt, self.KEY)
        recovered = c.playfair_decrypt(ct, self.KEY)
        self.assertTrue(recovered.startswith("BALXLOONX") or recovered.startswith("BALXLOON"))

    def test_empty_input_does_not_crash(self):
        # Only punctuation/digits -> _clean() strips everything -> empty
        # pairs list; must return "" cleanly, not IndexError on pairs[-1].
        self.assertEqual(c.playfair_encrypt("123!!!", self.KEY), "")


class TestRowTransposition(unittest.TestCase):
    def test_roundtrip_exact_multiple(self):
        pt = "ATTACKATDAWN"
        ct = c.row_transposition_encrypt(pt, "4312")
        self.assertEqual(c.row_transposition_decrypt(ct, "4312"), pt)

    def test_roundtrip_with_padding(self):
        pt = "ATTACKPOSTPONEDUNTILTWOAM"
        ct = c.row_transposition_encrypt(pt, "4312567")
        recovered = c.row_transposition_decrypt(ct, "4312567")
        self.assertTrue(recovered.startswith(pt))  # padded with filler 'X' at the end

    def test_rejects_malformed_key(self):
        with self.assertRaises(ValueError):
            c.row_transposition_encrypt("TEST", "1133")  # not a permutation

    def test_decrypt_rejects_ciphertext_not_a_multiple_of_key_length(self):
        # Hand-typed/truncated ciphertext whose length isn't a multiple of
        # the key must raise, not silently truncate and return wrong text.
        with self.assertRaises(ValueError):
            c.row_transposition_decrypt("ATTACKATDAW", "4312")  # 11 chars, not a multiple of 4


class TestAutokey(unittest.TestCase):
    def test_roundtrip(self):
        pt = "ATTACKATDAWN"
        ct = c.autokey_encrypt(pt, "DECEPTIVE")
        self.assertEqual(c.autokey_decrypt(ct, "DECEPTIVE"), pt)

    def test_different_keywords_give_different_ciphertext(self):
        pt = "ATTACKATDAWN"
        self.assertNotEqual(c.autokey_encrypt(pt, "DECEPTIVE"), c.autokey_encrypt(pt, "LEMON"))

    def test_key_used_after_keyword_is_the_plaintext_itself(self):
        # This is what makes it "autokey": once the keyword runs out, the
        # plaintext itself continues the key stream.
        pt = "HELLOWORLD"
        keyword = "AB"
        ct = c.autokey_encrypt(pt, keyword)
        # letter 2 onward uses P[0], P[1], ... as the key -> verify by
        # reconstructing the third ciphertext letter by hand.
        p2 = c.ALPHABET.index(pt[2])     # 'L'
        key2 = c.ALPHABET.index(pt[0])   # keystream[2] == plaintext[0] == 'H'
        expected_c2 = c.ALPHABET[(p2 + key2) % 26]
        self.assertEqual(ct[2], expected_c2)

    def test_empty_keyword_rejected_by_both_directions(self):
        # Previously encrypt("", ...) silently "succeeded" (used the
        # plaintext as its own key from position 0) while decrypt crashed
        # with IndexError on the first letter -- both must now raise the
        # same clear ValueError instead.
        with self.assertRaises(ValueError):
            c.autokey_encrypt("ATTACKATDAWN", "")
        with self.assertRaises(ValueError):
            c.autokey_decrypt("ATTACKATDAWN", "")


if __name__ == "__main__":
    unittest.main()
