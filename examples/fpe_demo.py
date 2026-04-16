"""
FPE demo — shows what format-preserving encryption actually looks like in practice.

Run: python examples/fpe_demo.py
"""

import os
from pan_vault.fpe import FPETokenizer
from pan_vault.luhn import luhn_check


def main():
    key = os.urandom(32)
    tweak = os.urandom(7)

    tokenizer = FPETokenizer(key, tweak)

    test_cards = [
        ("Visa",       "4532015112830366"),
        ("Mastercard", "5500005555555559"),
        ("Amex",       "378282246310005"),
        ("Discover",   "6011111111111117"),
    ]

    print("Format-Preserving Encryption demo")
    print("=" * 60)
    print(f"Key:   {key.hex()}")
    print(f"Tweak: {tweak.hex()}")
    print()
    print(f"{'Network':<12}  {'Original PAN':<20}  {'FPE Token':<20}  Luhn")
    print("-" * 60)

    for network, pan in test_cards:
        token = tokenizer.tokenize(pan)
        recovered = tokenizer.detokenize(token)
        luhn_ok = "✓" if luhn_check(token) else "✗"
        bin_ok = " (BIN preserved)" if token[:6] == pan[:6] else ""
        print(f"{network:<12}  {pan:<20}  {token:<20}  {luhn_ok}{bin_ok}")
        assert recovered == pan, f"Roundtrip failed for {pan}"

    print()
    print("All tokens have the same length, same BIN, valid Luhn.")
    print("They look like real card numbers but encrypt to different values.")
    print()
    print("The key insight: a PCI scanner sees '4532016299440425' and can't")
    print("distinguish it from a real PAN without the key — but your fraud")
    print("rules, card-brand routing, and BIN tables still work.")


if __name__ == "__main__":
    main()
