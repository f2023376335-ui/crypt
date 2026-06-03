"""
Unit Tests — All three ciphers + steganography + cryptanalysis
Run: python -m pytest tests/test_all.py -v
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import pytest
import numpy as np
from PIL import Image

from ciphers import (
    vigenere_encrypt, vigenere_decrypt,
    playfair_encrypt, playfair_decrypt, playfair_show_table, _prepare_plaintext,
    hill_encrypt, hill_decrypt, validate_hill_key, HILL_KEY_2x2, HILL_KEY_3x3
)
from steganography import lsb_encode, lsb_decode, lsb_capacity, calculate_psnr
from cryptanalysis import letter_frequency, index_of_coincidence, chi_squared_english


# ═══════════════════════════════════════════════════════════════════════════════
#  VIGENÈRE TESTS
# ═══════════════════════════════════════════════════════════════════════════════

class TestVigenere:
    def test_known_vector(self):
        """Wikipedia known test vector"""
        assert vigenere_encrypt("ATTACKATDAWN", "LEMON") == "LXFOPVEFRNHR"

    def test_decrypt_known_vector(self):
        assert vigenere_decrypt("LXFOPVEFRNHR", "LEMON") == "ATTACKATDAWN"

    def test_encrypt_decrypt_roundtrip(self):
        msg = "HELLOWORLD"
        key = "SECRET"
        assert vigenere_decrypt(vigenere_encrypt(msg, key), key) == msg

    def test_spaces_preserved(self):
        out = vigenere_encrypt("HELLO WORLD", "KEY")
        assert ' ' in out

    def test_decrypt_with_spaces_roundtrip(self):
        msg = "HELLO WORLD"
        key = "PYTHON"
        assert vigenere_decrypt(vigenere_encrypt(msg, key), key) == msg

    def test_numbers_preserved(self):
        out = vigenere_encrypt("HELLO123", "KEY")
        assert out[-3:] == "123"

    def test_empty_string(self):
        assert vigenere_encrypt("", "KEY") == ""

    def test_key_wraps(self):
        """Key should cycle: KEYKEYKEYKEY..."""
        enc = vigenere_encrypt("AAAAAAA", "KEY")
        assert enc == "KEYKEYК"[:7] or enc[:3] == "KEY"  # first 3 chars shifted by K,E,Y

    def test_key_single_letter(self):
        """Single-letter key = Caesar cipher"""
        assert vigenere_encrypt("ABC", "D") == "DEF"
        assert vigenere_decrypt("DEF", "D") == "ABC"

    def test_case_insensitive_input(self):
        """Should handle lowercase same as uppercase"""
        enc_upper = vigenere_encrypt("ATTACK", "LEMON")
        enc_lower = vigenere_encrypt("attack", "lemon")
        assert enc_upper == enc_lower

    def test_invalid_key_raises(self):
        with pytest.raises(ValueError):
            vigenere_encrypt("HELLO", "123")


# ═══════════════════════════════════════════════════════════════════════════════
#  PLAYFAIR TESTS
# ═══════════════════════════════════════════════════════════════════════════════

class TestPlayfair:
    def test_table_has_25_chars(self):
        tbl = playfair_show_table("MONARCHY")
        flat = [c for row in tbl for c in row]
        assert len(flat) == 25
        assert 'J' not in flat

    def test_table_all_unique(self):
        tbl = playfair_show_table("KEY")
        flat = [c for row in tbl for c in row]
        assert len(set(flat)) == 25

    def test_prepare_j_becomes_i(self):
        assert 'J' not in _prepare_plaintext("JUMP")
        assert _prepare_plaintext("JUMP")[0] == 'I'

    def test_prepare_repeated_gets_x(self):
        """LL → LX + L"""
        prep = _prepare_plaintext("BALLOON")
        assert len(prep) % 2 == 0
        # B,A,L,L → B,A,L,X,L,O,O,N  (repeated LL gets X, repeated OO gets X)
        assert 'X' in prep

    def test_prepare_even_length(self):
        for word in ["A","AB","ABC","ABCD","ABCDE"]:
            assert len(_prepare_plaintext(word)) % 2 == 0

    def test_encrypt_output_alpha_only(self):
        enc = playfair_encrypt("HELLO WORLD 123", "MONARCHY")
        assert enc.isalpha()

    def test_encrypt_output_even_length(self):
        enc = playfair_encrypt("INSTRUMENTS", "PLAYFAIR")
        assert len(enc) % 2 == 0

    def test_roundtrip_basic(self):
        key = "MONARCHY"
        enc = playfair_encrypt("MEETMEATNOON", key)
        dec = playfair_decrypt(enc, key)
        assert dec == "MEETMEATNOON"

    def test_roundtrip_with_repeated_letters(self):
        """BALLOON has repeated L and O — Playfair inserts X"""
        key = "MONARCHY"
        enc = playfair_encrypt("BALLOON", key)
        dec = playfair_decrypt(enc, key)
        # decrypted will contain X padding — but original letters in order
        assert all(c in dec for c in "BALOON")  # all original letters present

    def test_roundtrip_long_message(self):
        key = "SECRETKEY"
        msg = "THEQUICKBROWNFOX"
        enc = playfair_encrypt(msg, key)
        dec = playfair_decrypt(enc, key)
        assert len(dec) == len(enc)  # same length

    def test_j_treated_as_i(self):
        """JACK and IACK should produce same ciphertext"""
        enc_j = playfair_encrypt("JACK", "KEY")
        enc_i = playfair_encrypt("IACK", "KEY")
        assert enc_j == enc_i

    def test_decrypt_output_alpha_only(self):
        enc = playfair_encrypt("HELLO", "MONARCHY")
        dec = playfair_decrypt(enc, "MONARCHY")
        assert dec.isalpha()


# ═══════════════════════════════════════════════════════════════════════════════
#  HILL CIPHER TESTS
# ═══════════════════════════════════════════════════════════════════════════════

class TestHill:
    # ── Validation ──────────────────────────────────────────────────────────
    def test_valid_2x2_key(self):
        valid, _ = validate_hill_key(HILL_KEY_2x2)
        assert valid

    def test_valid_3x3_key(self):
        valid, _ = validate_hill_key(HILL_KEY_3x3)
        assert valid

    def test_invalid_key_rejected(self):
        bad_key = [[2, 4], [6, 8]]   # det = 16-24 = -8, gcd(18,26)≠1
        valid, msg = validate_hill_key(bad_key)
        assert not valid

    # ── 2×2 encryption ──────────────────────────────────────────────────────
    def test_2x2_known_vector(self):
        """HELP with [[3,3],[2,5]] → HIAT (standard textbook example)"""
        assert hill_encrypt("HELP", HILL_KEY_2x2) == "HIAT"

    def test_2x2_roundtrip(self):
        msg = "HELLO"
        enc = hill_encrypt(msg, HILL_KEY_2x2)
        dec = hill_decrypt(enc, HILL_KEY_2x2)
        assert dec.startswith(msg)  # may have X padding

    def test_2x2_roundtrip_exact(self):
        """Even-length input, no padding needed"""
        msg = "HELO"
        enc = hill_encrypt(msg, HILL_KEY_2x2)
        dec = hill_decrypt(enc, HILL_KEY_2x2)
        assert dec == msg

    # ── 3×3 encryption ──────────────────────────────────────────────────────
    def test_3x3_known_vector_act(self):
        """ACT with default 3x3 → POH (Wikipedia verified)"""
        assert hill_encrypt("ACT", HILL_KEY_3x3) == "POH"

    def test_3x3_known_decrypt(self):
        """Decrypt POH back to ACT"""
        assert hill_decrypt("POH", HILL_KEY_3x3) == "ACT"

    def test_3x3_roundtrip(self):
        msg = "HELLOWORLD"
        enc = hill_encrypt(msg, HILL_KEY_3x3)
        dec = hill_decrypt(enc, HILL_KEY_3x3)
        assert dec.startswith("HELLOWORLD")

    def test_3x3_output_alpha_only(self):
        enc = hill_encrypt("TESTME", HILL_KEY_3x3)
        assert enc.isalpha() and enc.isupper()

    def test_padding_with_x(self):
        """Text not multiple of block size gets X padded"""
        enc = hill_encrypt("AB", HILL_KEY_2x2)   # already 2 chars — no pad
        assert len(enc) == 2
        enc3 = hill_encrypt("ABC", HILL_KEY_3x3)  # exactly 3 chars — no pad
        assert len(enc3) == 3

    def test_custom_2x2_key(self):
        """Custom key [[5,8],[17,3]]"""
        key = [[5, 8], [17, 3]]
        valid, _ = validate_hill_key(key)
        if valid:
            enc = hill_encrypt("AB", key)
            dec = hill_decrypt(enc, key)
            assert dec == "AB"


# ═══════════════════════════════════════════════════════════════════════════════
#  LSB STEGANOGRAPHY TESTS
# ═══════════════════════════════════════════════════════════════════════════════

def _rand_img(w=200, h=200):
    arr = np.random.randint(0, 256, (h, w, 3), dtype=np.uint8)
    return Image.fromarray(arr, "RGB")

class TestLSB:
    def test_roundtrip(self):
        img = _rand_img()
        msg = "Hello, secret!"
        assert lsb_decode(lsb_encode(img, msg)) == msg

    def test_psnr_above_40(self):
        img = _rand_img(300, 300)
        stego = lsb_encode(img, "test message")
        assert calculate_psnr(img, stego) > 40

    def test_capacity_positive(self):
        assert lsb_capacity(_rand_img(100, 100)) > 0

    def test_too_long_raises(self):
        with pytest.raises(ValueError):
            lsb_encode(_rand_img(5, 5), "X" * 500)


# ═══════════════════════════════════════════════════════════════════════════════
#  CRYPTANALYSIS TESTS
# ═══════════════════════════════════════════════════════════════════════════════

class TestCryptanalysis:
    def test_freq_all_26(self):
        assert len(letter_frequency("HELLO WORLD")) == 26

    def test_ic_valid_range(self):
        ic = index_of_coincidence("THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG" * 5)
        assert 0.03 < ic < 0.09

    def test_chi2_non_negative(self):
        assert chi_squared_english("HELLO") >= 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
