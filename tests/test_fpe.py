import os
import pytest
from pan_vault.fpe import FF3Cipher, FPETokenizer
from pan_vault.luhn import luhn_check
from pan_vault.exceptions import InvalidPANError


# ---------------------------------------------------------------------------
# FF3Cipher — low-level tests
# ---------------------------------------------------------------------------

class TestFF3Cipher:
    """
    Using the key and tweak from the NIST test vectors (the ones published
    alongside SP 800-38G). FF3-1 changed the tweak size from 8 to 7 bytes,
    so these aren't the official NIST FF3-1 vectors — but the roundtrip is
    what matters here.
    """

    KEY_128 = bytes.fromhex("EF4359D8D580AA4F7F036D6F04FC6A94")
    TWEAK_7 = bytes.fromhex("D8E7920AFA330A")

    def test_roundtrip_16_digits(self):
        cipher = FF3Cipher(self.KEY_128, self.TWEAK_7)
        plain = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5]
        encrypted = cipher.encrypt(plain)
        decrypted = cipher.decrypt(encrypted)
        assert decrypted == plain

    def test_roundtrip_preserves_length(self):
        cipher = FF3Cipher(self.KEY_128, self.TWEAK_7)
        for length in [7, 10, 13, 16, 19]:  # 6 is below FF3-1 min for radix=10
            plain = [i % 10 for i in range(length)]
            encrypted = cipher.encrypt(plain)
            assert len(encrypted) == length
            assert cipher.decrypt(encrypted) == plain

    def test_different_tweaks_give_different_output(self):
        key = os.urandom(16)
        plain = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6]
        c1 = FF3Cipher(key, os.urandom(7)).encrypt(plain)
        c2 = FF3Cipher(key, os.urandom(7)).encrypt(plain)
        # Astronomically unlikely to collide
        assert c1 != c2

    def test_different_keys_give_different_output(self):
        tweak = os.urandom(7)
        plain = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6]
        c1 = FF3Cipher(os.urandom(16), tweak).encrypt(plain)
        c2 = FF3Cipher(os.urandom(16), tweak).encrypt(plain)
        assert c1 != c2

    def test_invalid_key_length(self):
        with pytest.raises(ValueError, match="Key must be"):
            FF3Cipher(b"short", self.TWEAK_7)

    def test_invalid_tweak_length(self):
        with pytest.raises(ValueError, match="tweak must be"):
            FF3Cipher(self.KEY_128, b"tolong!!")

    def test_input_too_short(self):
        cipher = FF3Cipher(self.KEY_128, self.TWEAK_7)
        with pytest.raises(ValueError, match="out of range"):
            cipher.encrypt([1, 2, 3])  # less than min_len for radix=10

    def test_256_bit_key(self):
        key = os.urandom(32)
        tweak = os.urandom(7)
        cipher = FF3Cipher(key, tweak)
        plain = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3]
        assert cipher.decrypt(cipher.encrypt(plain)) == plain


# ---------------------------------------------------------------------------
# FPETokenizer — higher-level tests
# ---------------------------------------------------------------------------

VALID_PANS = [
    "4532015112830366",   # Visa 16
    "4111111111111111",   # Visa 16
    "5500005555555559",   # Mastercard 16
    "378282246310005",    # Amex 15
    "6011111111111117",   # Discover 16
]


class TestFPETokenizer:
    KEY = bytes.fromhex("EF4359D8D580AA4F7F036D6F04FC6A94AB3D4E5F6A7B8C9D0E1F203142434445")
    TWEAK = bytes.fromhex("D8E7920AFA330A")

    def _tok(self, **kwargs):
        defaults = dict(key=self.KEY, tweak=self.TWEAK)
        defaults.update(kwargs)
        return FPETokenizer(**defaults)

    def test_roundtrip_all_valid_pans(self):
        tok = self._tok()
        for pan in VALID_PANS:
            token = tok.tokenize(pan)
            assert tok.detokenize(token) == pan

    def test_token_same_length(self):
        tok = self._tok()
        for pan in VALID_PANS:
            assert len(tok.tokenize(pan)) == len(pan)

    def test_bin_preserved_by_default(self):
        tok = self._tok()
        for pan in VALID_PANS:
            token = tok.tokenize(pan)
            assert token[:6] == pan[:6], f"BIN changed for {pan}"

    def test_luhn_preserved_by_default(self):
        tok = self._tok()
        for pan in VALID_PANS:
            token = tok.tokenize(pan)
            assert luhn_check(token), f"Token fails Luhn: {token}"

    def test_bin_not_preserved_when_disabled(self):
        tok = self._tok(preserve_bin=False)
        # With BIN encryption, tokens may differ in first 6 digits.
        # We just check roundtrip still works.
        pan = VALID_PANS[0]
        token = tok.tokenize(pan)
        assert tok.detokenize(token) == pan

    def test_luhn_not_preserved_when_disabled(self):
        tok = self._tok(preserve_luhn=False)
        pan = VALID_PANS[0]
        token = tok.tokenize(pan)
        # Token is all digits, same length, but Luhn is not guaranteed
        assert len(token) == len(pan)
        assert token.isdigit()
        assert tok.detokenize(token) == pan

    def test_invalid_pan_raises(self):
        tok = self._tok()
        with pytest.raises(InvalidPANError):
            tok.tokenize("4532015112830367")  # bad check digit

    def test_different_key_different_token(self):
        pan = VALID_PANS[0]
        t1 = FPETokenizer(os.urandom(32), self.TWEAK).tokenize(pan)
        t2 = FPETokenizer(os.urandom(32), self.TWEAK).tokenize(pan)
        assert t1 != t2

    def test_different_tweak_different_token(self):
        pan = VALID_PANS[0]
        t1 = FPETokenizer(self.KEY, os.urandom(7)).tokenize(pan)
        t2 = FPETokenizer(self.KEY, os.urandom(7)).tokenize(pan)
        assert t1 != t2

    def test_deterministic(self):
        tok = self._tok()
        pan = VALID_PANS[0]
        assert tok.tokenize(pan) == tok.tokenize(pan)
