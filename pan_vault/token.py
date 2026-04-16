"""
Random token strategy — the simplest way to get PANs out of your database.

The idea: replace the PAN with a random string that means nothing outside this
vault. Store the mapping encrypted on disk. To recover the PAN you need the
vault file AND the key.

The vault is AES-256-GCM encrypted JSON. GCM gives us both confidentiality and
integrity — if someone tampers with the file, decryption fails loudly instead of
silently returning garbage.

Key derivation uses PBKDF2-HMAC-SHA256 with a random salt stored alongside the
ciphertext. If you're using a raw 32-byte key instead of a password, you can
skip derivation entirely — just pass `password=None` and `raw_key=<bytes>`.
"""

import json
import os
import secrets
import base64
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from .luhn import luhn_check
from .exceptions import InvalidPANError, TokenNotFoundError, VaultCorruptedError


_TOKEN_PREFIX = "tok_"
_TOKEN_LENGTH = 16  # chars after prefix, looks like a card number length


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    return kdf.derive(password.encode())


class RandomTokenVault:
    """
    Vault that maps PANs to random opaque tokens.

    Tokens look like `tok_4532015112830366` — not a valid PAN, clearly a token,
    safe to store anywhere. The actual PAN lives only in the encrypted vault.

    Usage::

        vault = RandomTokenVault("vault.enc", password="my-secret")
        token = vault.tokenize("4532015112830366")
        pan = vault.detokenize(token)
    """

    def __init__(
        self,
        vault_path: str | Path,
        password: str | None = None,
        raw_key: bytes | None = None,
    ):
        if password is None and raw_key is None:
            raise ValueError("Either password or raw_key must be provided")
        if password is not None and raw_key is not None:
            raise ValueError("Provide either password or raw_key, not both")

        self._path = Path(vault_path)
        self._password = password
        self._raw_key = raw_key
        self._data: dict[str, str] = {}  # token -> PAN
        self._reverse: dict[str, str] = {}  # PAN -> token

        if self._path.exists() and self._path.stat().st_size > 0:
            self._load()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def tokenize(self, pan: str) -> str:
        """Return a token for this PAN. Idempotent — same PAN always gets the same token."""
        pan = pan.replace(" ", "").replace("-", "")

        if not luhn_check(pan):
            raise InvalidPANError(f"PAN fails Luhn check: {pan[:6]}...{pan[-4:]}")

        if pan in self._reverse:
            return self._reverse[pan]

        token = self._new_token()
        self._data[token] = pan
        self._reverse[pan] = token
        self._save()
        return token

    def detokenize(self, token: str) -> str:
        """Return the PAN for a given token."""
        if token not in self._data:
            raise TokenNotFoundError(f"Unknown token: {token}")
        return self._data[token]

    def __len__(self) -> int:
        return len(self._data)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _new_token(self) -> str:
        while True:
            digits = "".join([str(secrets.randbelow(10)) for _ in range(_TOKEN_LENGTH)])
            token = _TOKEN_PREFIX + digits
            if token not in self._data:
                return token

    def _get_key(self, salt: bytes) -> bytes:
        if self._raw_key is not None:
            if len(self._raw_key) != 32:
                raise ValueError("raw_key must be exactly 32 bytes")
            return self._raw_key
        return _derive_key(self._password, salt)  # type: ignore[arg-type]

    def _save(self) -> None:
        salt = os.urandom(16)
        key = self._get_key(salt)
        nonce = os.urandom(12)

        plaintext = json.dumps(self._data).encode()
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)

        payload = {
            "v": 1,
            "salt": base64.b64encode(salt).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ct": base64.b64encode(ciphertext).decode(),
        }
        self._path.write_text(json.dumps(payload))

    def _load(self) -> None:
        try:
            payload = json.loads(self._path.read_text())
            salt = base64.b64decode(payload["salt"])
            nonce = base64.b64decode(payload["nonce"])
            ciphertext = base64.b64decode(payload["ct"])

            key = self._get_key(salt)
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
            self._data = json.loads(plaintext)
            self._reverse = {v: k for k, v in self._data.items()}
        except (KeyError, json.JSONDecodeError) as e:
            raise VaultCorruptedError(f"Vault file is malformed: {e}") from e
        except Exception as e:
            raise VaultCorruptedError(f"Failed to decrypt vault (wrong key?): {e}") from e
