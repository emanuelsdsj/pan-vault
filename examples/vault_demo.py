"""
Random token vault demo — store PANs in an encrypted vault, use opaque tokens everywhere else.

Run: python examples/vault_demo.py
"""

import os
import tempfile
from pan_vault.token import RandomTokenVault


def main():
    vault_file = tempfile.mktemp(suffix=".vault")
    password = "super-secret-password"

    print("Random Token Vault demo")
    print("=" * 50)
    print(f"Vault: {vault_file}")
    print()

    # --- Tokenize some PANs ---
    vault = RandomTokenVault(vault_file, password=password)

    pans = [
        "4532015112830366",
        "5500005555555559",
        "378282246310005",
    ]

    tokens = []
    for pan in pans:
        token = vault.tokenize(pan)
        tokens.append(token)
        masked = pan[:6] + "..." + pan[-4:]
        print(f"  {masked}  →  {token}")

    print(f"\n{len(vault)} PANs in vault, saved to disk.")
    print()

    # --- Simulate reopening the vault (e.g. on next request) ---
    print("Reopening vault with the same password...")
    vault2 = RandomTokenVault(vault_file, password=password)

    print("Detokenizing:")
    for token, original_pan in zip(tokens, pans):
        recovered = vault2.detokenize(token)
        assert recovered == original_pan
        print(f"  {token}  →  {recovered}")

    print()
    print("What's on disk is AES-256-GCM encrypted.")
    print("Without the password, the file is useless.")

    # Show what wrong password looks like
    try:
        RandomTokenVault(vault_file, password="wrong-password")
    except Exception as e:
        print(f"\nWith wrong password: {type(e).__name__}: {e}")

    os.unlink(vault_file)


if __name__ == "__main__":
    main()
