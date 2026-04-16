"""
Format-Preserving Encryption using FF3-1 (NIST SP 800-38G Rev. 1).

This is what payment processors actually use when they need a token that still
looks like a card number — same length, same digit format, passes basic
validation. Voltage SecureData, for example, is built on FF3.

Why FF3-1 instead of FF3? FF3 had a vulnerability where an attacker with access
to ~2^(n/2) chosen plaintexts could recover the key. FF3-1 addresses this by
reducing the tweak from 8 bytes to 7 bytes, which changes the internal structure
enough to close the attack. NIST published the revision in 2019.

The algorithm is a Feistel network with 8 rounds over a numeral string:
  - Split input X into left half A and right half B
  - Each round: compute a PRF using AES (key reversed, then applied to REV(P))
    and use it to compute a new character string
  - After 8 rounds, return A || B

The "format" is preserved because we're working in modular arithmetic over the
character set — addition mod r^m keeps the result the same length, same radix.

References:
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38Gr1-draft.pdf
  https://csrc.nist.gov/publications/detail/sp/800-38g/rev-1/final
"""

import math
import struct
from typing import Sequence

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from .luhn import luhn_check, luhn_generate
from .exceptions import InvalidPANError


_ROUNDS = 8


def _rev_bytes(b: bytes) -> bytes:
    return b[::-1]


def _num_radix(digits: list[int], radix: int) -> int:
    """Convert a list of digits in the given radix to an integer."""
    result = 0
    for d in digits:
        result = result * radix + d
    return result


def _str_m_radix(num: int, m: int, radix: int) -> list[int]:
    """Convert an integer to a list of m digits in the given radix (big-endian)."""
    digits = []
    for _ in range(m):
        digits.append(num % radix)
        num //= radix
    return list(reversed(digits))


def _prf_ff3(rev_key: bytes, block: bytes) -> bytes:
    """AES ECB with the reversed key, operating on a single 16-byte block."""
    cipher = Cipher(
        algorithms.AES(rev_key),
        modes.ECB(),
        backend=default_backend(),
    )
    enc = cipher.encryptor()
    return enc.update(block) + enc.finalize()


class FF3Cipher:
    """
    FF3-1 cipher for digit strings.

    The tweak is the mechanism for domain separation — encrypting the same PAN
    with different tweaks gives completely different tokens. In practice you'd
    use something like the merchant ID or terminal ID as the tweak.

    Args:
        key: 16, 24, or 32 bytes (AES-128, AES-192, or AES-256)
        tweak: exactly 7 bytes (FF3-1 spec)
        radix: size of the alphabet, default 10 (digits 0-9)
    """

    def __init__(self, key: bytes, tweak: bytes, radix: int = 10):
        if len(key) not in (16, 24, 32):
            raise ValueError("Key must be 16, 24, or 32 bytes")
        if len(tweak) != 7:
            raise ValueError("FF3-1 tweak must be exactly 7 bytes")
        if radix < 2 or radix > 65536:
            raise ValueError("Radix must be between 2 and 65536")

        self._radix = radix
        self._rev_key = _rev_bytes(key)
        self._tweak = tweak

        # Minimum input length: 2 * ceil(log_r(2^19.931..))
        # Practical minimum for radix=10 is 6 digits
        min_len = math.ceil(math.log(1 << 20, radix))
        self._min_len = max(2, min_len)
        self._max_len = 2 * math.floor(math.log(1 << 96, radix))

    def encrypt(self, plaintext: Sequence[int]) -> list[int]:
        return self._crypt(list(plaintext), encrypt=True)

    def decrypt(self, ciphertext: Sequence[int]) -> list[int]:
        return self._crypt(list(ciphertext), encrypt=False)

    def _crypt(self, x: list[int], encrypt: bool) -> list[int]:
        n = len(x)
        if n < self._min_len or n > self._max_len:
            raise ValueError(
                f"Input length {n} out of range [{self._min_len}, {self._max_len}]"
            )

        radix = self._radix
        u = math.ceil(n / 2)
        v = n - u

        a = x[:u]
        b = x[u:]

        # FF3-1 tweak split: T_L = T[0..3], T_R = T[4]&0xF0 || T[5..6] || 0x00
        t_left = self._tweak[:4]
        t_right = bytes([self._tweak[4] & 0xF0]) + self._tweak[5:7] + b"\x00"

        rounds = range(_ROUNDS) if encrypt else range(_ROUNDS - 1, -1, -1)

        for i in rounds:
            if i % 2 == 0:
                m = u
                w = _rev_bytes(t_right)
            else:
                m = v
                w = _rev_bytes(t_left)

            i_bytes = struct.pack(">I", i)
            w_xor_i = bytes(wb ^ ib for wb, ib in zip(w, i_bytes))

            # Key difference between encrypt and decrypt:
            # Encrypt PRF uses B; decrypt PRF uses A (per NIST SP 800-38G).
            prf_input_digits = b if encrypt else a
            prf_num = _num_radix(list(reversed(prf_input_digits)), radix)
            num_bytes = prf_num.to_bytes(12, "big")

            p = w_xor_i + num_bytes  # 16 bytes total

            rev_p = _rev_bytes(p)
            s = _rev_bytes(_prf_ff3(self._rev_key, rev_p))

            y = int.from_bytes(s, "big")

            if encrypt:
                # c = (NUMradix(REV(A)) + y) mod r^m
                c = (_num_radix(list(reversed(a)), radix) + y) % (radix ** m)
                big_c = list(reversed(_str_m_radix(c, m, radix)))
                a = b
                b = big_c
            else:
                # c = (NUMradix(REV(B)) - y) mod r^m
                c = (_num_radix(list(reversed(b)), radix) - y) % (radix ** m)
                big_c = list(reversed(_str_m_radix(c, m, radix)))
                b = a
                a = big_c

        return a + b


class FPETokenizer:
    """
    Format-preserving tokenizer that produces tokens indistinguishable from real PANs.

    The output token:
      - Same length as the input PAN
      - All digits
      - Valid Luhn checksum (we fix the last digit)
      - Same BIN (first 6 digits preserved)

    Preserving the BIN is useful when downstream systems use it for routing or
    display (e.g., showing the card brand). The Luhn fix means you can run the
    token through any basic validation without it failing immediately.

    The last digit (Luhn check digit) is not encrypted — we recompute it after
    encrypting digits 1..n-1. This means the encrypted payload is n-1 digits,
    not n. This is a conscious tradeoff: if you don't need Luhn preservation,
    just pass `preserve_luhn=False` and you get full n-digit encryption.

    Args:
        key: 16, 24, or 32 bytes
        tweak: 7 bytes, ideally tied to some context (merchant ID, etc.)
        preserve_bin: keep first 6 digits unchanged (default True)
        preserve_luhn: recompute check digit after encryption (default True)
    """

    def __init__(
        self,
        key: bytes,
        tweak: bytes,
        preserve_bin: bool = True,
        preserve_luhn: bool = True,
    ):
        self._key = key
        self._tweak = tweak
        self._preserve_bin = preserve_bin
        self._preserve_luhn = preserve_luhn

    def tokenize(self, pan: str) -> str:
        pan = pan.replace(" ", "").replace("-", "")
        if not luhn_check(pan):
            raise InvalidPANError(f"PAN fails Luhn check: {pan[:6]}...{pan[-4:]}")
        return self._transform(pan, encrypt=True)

    def detokenize(self, token: str) -> str:
        token = token.replace(" ", "").replace("-", "")
        return self._transform(token, encrypt=False)

    def _transform(self, value: str, encrypt: bool) -> str:
        digits = [int(c) for c in value]
        n = len(digits)

        if self._preserve_bin:
            bin_digits = digits[:6]
            payload = digits[6:]
        else:
            bin_digits = []
            payload = digits[:]

        if self._preserve_luhn and encrypt:
            # Don't encrypt the check digit — we'll recompute it
            to_encrypt = payload[:-1]
            cipher = FF3Cipher(self._key, self._tweak)
            encrypted = cipher.encrypt(to_encrypt)
            result_digits = bin_digits + encrypted
            # Recompute Luhn over the full number
            partial = "".join(str(d) for d in result_digits)
            return luhn_generate(partial)
        elif self._preserve_luhn and not encrypt:
            # Strip the check digit before decrypting
            to_decrypt = payload[:-1]
            cipher = FF3Cipher(self._key, self._tweak)
            decrypted = cipher.decrypt(to_decrypt)
            result_digits = bin_digits + decrypted
            partial = "".join(str(d) for d in result_digits)
            return luhn_generate(partial)
        else:
            cipher = FF3Cipher(self._key, self._tweak)
            if encrypt:
                transformed = cipher.encrypt(payload)
            else:
                transformed = cipher.decrypt(payload)
            return "".join(str(d) for d in bin_digits + transformed)
