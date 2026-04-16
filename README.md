# pan-vault

PAN tokenization in Python — two strategies, one library.

The core problem: you can't store card numbers in a regular database without dragging your entire infrastructure into PCI DSS scope. Tokenization replaces the PAN with something that means nothing outside your system. There are two fundamentally different ways to do this, with very different tradeoffs, and I wanted a clean implementation of both.

## Strategies

### Random Token

Replace the PAN with an opaque random string (`tok_1964802129962094`). The mapping lives in an AES-256-GCM encrypted vault on disk. Simple, secure, but stateful — you need the vault file to get the PAN back.

```python
from pan_vault import RandomTokenVault

vault = RandomTokenVault("cards.vault", password="my-secret")
token = vault.tokenize("4532015112830366")
# → tok_1964802129962094

pan = vault.detokenize(token)
# → 4532015112830366
```

### Format-Preserving Encryption (FF3-1)

The token looks like a real card number — same length, same BIN, valid Luhn checksum. This is what payment processors use when downstream systems expect a PAN format. Stateless: no vault file, just key + tweak.

```python
from pan_vault import FPETokenizer
import os

key = os.urandom(32)    # keep this safe
tweak = os.urandom(7)   # domain separator — use merchant ID, terminal ID, etc.

tok = FPETokenizer(key, tweak)
token = tok.tokenize("4532015112830366")
# → 4532016330542569  (same BIN, valid Luhn, different number)

pan = tok.detokenize(token)
# → 4532015112830366
```

The algorithm is FF3-1 (NIST SP 800-38G Rev. 1), a Feistel network over digit strings using AES as the PRF. FF3-1 reduced the tweak from 8 bytes to 7 to close a known chosen-plaintext attack against the original FF3.

## When to use which

**Random token** when you just need to get PANs out of your database. Tokens are unguessable, there's no mathematical relationship between token and PAN, and you can rotate keys by re-encrypting the vault. The downside: you need the vault file.

**FPE** when you need tokens that pass downstream PAN validation — legacy systems, card-brand routing tables, fraud rules that look at the BIN. The tradeoff is that the token is deterministic (same PAN + key + tweak always gives the same token), so it doesn't hide frequency information the way a random token does.

## CLI

```bash
# FPE
pan-vault fpe keygen
pan-vault fpe tokenize 4532015112830366 --key <hex> --tweak <hex>
pan-vault fpe detokenize 4532016330542569 --key <hex> --tweak <hex>

# Random token
pan-vault token tokenize 4532015112830366 --vault cards.vault --password secret
pan-vault token detokenize tok_1964802129962094 --vault cards.vault --password secret
pan-vault token list --vault cards.vault --password secret

# Pass credentials via env vars
export PAN_FPE_KEY=<hex>
export PAN_FPE_TWEAK=<hex>
export PAN_VAULT_PASSWORD=<password>
```

## Install

```bash
pip install -e ".[dev]"
```

Requires Python 3.10+. The only runtime dependency is `cryptography` (for AES) and `click` (for the CLI).

## Tests

```bash
pytest tests/ -v
# 38 passed
```

## Notes on FF3-1

The NIST minimum input length for radix=10 is 7 digits. PANs are 12–19 digits, so this isn't a constraint in practice. The implementation preserves the first 6 digits (BIN) and recomputes the Luhn check digit after encryption — both behaviors can be disabled.

The tweak is the domain separator. If you're tokenizing PANs for different merchants, use the merchant ID as the tweak. Same PAN with different tweaks produces completely different tokens — useful for limiting blast radius if one tweak is compromised.

FF3-1 is not a MAC — it doesn't authenticate the token. If someone flips bits in a stored FPE token, you'll decrypt garbage, not get an error. For storage integrity, wrap tokens in an authenticated structure or use the random token strategy instead.
