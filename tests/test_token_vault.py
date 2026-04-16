import os
import tempfile
import pytest
from pan_vault.token import RandomTokenVault
from pan_vault.exceptions import InvalidPANError, TokenNotFoundError, VaultCorruptedError


VISA = "4532015112830366"
MC = "5500005555555559"
AMEX = "378282246310005"


@pytest.fixture
def tmp_vault(tmp_path):
    return str(tmp_path / "test.vault")


class TestRandomTokenVault:
    def test_tokenize_returns_tok_prefix(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        token = v.tokenize(VISA)
        assert token.startswith("tok_")

    def test_tokenize_is_idempotent(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        assert v.tokenize(VISA) == v.tokenize(VISA)

    def test_different_pans_different_tokens(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        t1 = v.tokenize(VISA)
        t2 = v.tokenize(MC)
        assert t1 != t2

    def test_detokenize_recovers_pan(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        token = v.tokenize(VISA)
        assert v.detokenize(token) == VISA

    def test_persists_across_instances(self, tmp_vault):
        v1 = RandomTokenVault(tmp_vault, password="pass")
        token = v1.tokenize(VISA)

        v2 = RandomTokenVault(tmp_vault, password="pass")
        assert v2.detokenize(token) == VISA

    def test_wrong_password_raises(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="correct")
        v.tokenize(VISA)

        with pytest.raises(VaultCorruptedError):
            RandomTokenVault(tmp_vault, password="wrong")

    def test_unknown_token_raises(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        with pytest.raises(TokenNotFoundError):
            v.detokenize("tok_9999999999999999")

    def test_invalid_pan_raises(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        with pytest.raises(InvalidPANError):
            v.tokenize("4532015112830367")  # bad check digit

    def test_raw_key(self, tmp_vault):
        key = os.urandom(32)
        v = RandomTokenVault(tmp_vault, raw_key=key)
        token = v.tokenize(VISA)

        v2 = RandomTokenVault(tmp_vault, raw_key=key)
        assert v2.detokenize(token) == VISA

    def test_len(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        assert len(v) == 0
        v.tokenize(VISA)
        assert len(v) == 1
        v.tokenize(MC)
        assert len(v) == 2
        v.tokenize(VISA)  # idempotent, no new entry
        assert len(v) == 2

    def test_multiple_pans(self, tmp_vault):
        v = RandomTokenVault(tmp_vault, password="pass")
        pans = [VISA, MC, AMEX]
        tokens = [v.tokenize(p) for p in pans]

        assert len(set(tokens)) == 3
        for pan, token in zip(pans, tokens):
            assert v.detokenize(token) == pan

    def test_no_auth_raises(self, tmp_vault):
        with pytest.raises(ValueError):
            RandomTokenVault(tmp_vault)

    def test_both_auth_raises(self, tmp_vault):
        with pytest.raises(ValueError):
            RandomTokenVault(tmp_vault, password="pass", raw_key=os.urandom(32))
