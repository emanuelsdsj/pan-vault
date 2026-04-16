import pytest
from pan_vault.luhn import luhn_check, luhn_generate


VALID_PANS = [
    "4532015112830366",   # Visa
    "4111111111111111",   # Visa test
    "5500005555555559",   # Mastercard
    "378282246310005",    # Amex
    "6011111111111117",   # Discover
]

INVALID_PANS = [
    "4532015112830367",   # last digit off by one
    "1234567890123456",
    "9999999999999999",   # fails Luhn
]


def test_valid_pans():
    for pan in VALID_PANS:
        assert luhn_check(pan), f"Expected {pan} to pass Luhn"


def test_invalid_pans():
    for pan in INVALID_PANS:
        assert not luhn_check(pan), f"Expected {pan} to fail Luhn"


def test_too_short():
    assert not luhn_check("12345")


def test_too_long():
    assert not luhn_check("1" * 20)


def test_non_digit_chars_ignored():
    # Spaces and dashes are stripped in other layers, but raw non-digits should
    # just make Luhn return False since they can't be parsed as digits.
    # Actually our implementation uses isdigit() so non-digits are skipped —
    # but the resulting digit count may be too short.
    result = luhn_check("4532-0151-1283-0366")
    # After stripping dashes, 16 digits remain — should pass. But our luhn_check
    # doesn't strip, it uses isdigit() which skips dashes.
    assert result  # dashes are skipped, digits pass


def test_luhn_generate():
    for pan in VALID_PANS:
        partial = pan[:-1]
        generated = luhn_generate(partial)
        assert generated == pan, f"luhn_generate({partial!r}) = {generated!r}, expected {pan!r}"


def test_luhn_generate_roundtrip():
    partials = ["453201511283036", "411111111111111", "37828224631000"]
    for partial in partials:
        full = luhn_generate(partial)
        assert luhn_check(full), f"Generated PAN fails Luhn: {full}"
        assert full.startswith(partial)
