"""
CLI for pan-vault — tokenize PANs from the terminal.

Two modes:
  token   Random opaque token, stored in an encrypted vault file.
  fpe     Format-preserving token — looks like a real PAN.

For the token strategy, you need the vault file + password to recover the PAN.
For FPE, you need the key + tweak (no vault file required, it's stateless).

Examples:

  # Random token
  pan-vault token tokenize 4532015112830366 --vault my.vault --password secret
  pan-vault token detokenize tok_1234567890123456 --vault my.vault --password secret

  # FPE
  pan-vault fpe tokenize 4532015112830366 --key <hex32> --tweak <hex7>
  pan-vault fpe detokenize 4532019808979198 --key <hex32> --tweak <hex7>

Keys for FPE can be generated with:
  python3 -c "import os; print(os.urandom(32).hex())"
  python3 -c "import os; print(os.urandom(7).hex())"
"""

import os
import sys
import click

from .token import RandomTokenVault
from .fpe import FPETokenizer
from .exceptions import InvalidPANError, TokenNotFoundError, VaultCorruptedError


@click.group()
def main():
    """PAN tokenization — random tokens and format-preserving encryption."""
    pass


# ---------------------------------------------------------------------------
# Random token subcommands
# ---------------------------------------------------------------------------

@main.group()
def token():
    """Random opaque token strategy (requires a vault file)."""
    pass


@token.command("tokenize")
@click.argument("pan")
@click.option("--vault", required=True, help="Path to the encrypted vault file")
@click.option("--password", envvar="PAN_VAULT_PASSWORD", prompt=True, hide_input=True)
def token_tokenize(pan, vault, password):
    """Tokenize a PAN and store it in the vault."""
    try:
        v = RandomTokenVault(vault, password=password)
        tok = v.tokenize(pan)
        click.echo(tok)
    except InvalidPANError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    except VaultCorruptedError as e:
        click.echo(f"Vault error: {e}", err=True)
        sys.exit(1)


@token.command("detokenize")
@click.argument("tok")
@click.option("--vault", required=True, help="Path to the encrypted vault file")
@click.option("--password", envvar="PAN_VAULT_PASSWORD", prompt=True, hide_input=True)
def token_detokenize(tok, vault, password):
    """Recover the original PAN from a token."""
    try:
        v = RandomTokenVault(vault, password=password)
        pan = v.detokenize(tok)
        click.echo(pan)
    except TokenNotFoundError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    except VaultCorruptedError as e:
        click.echo(f"Vault error: {e}", err=True)
        sys.exit(1)


@token.command("list")
@click.option("--vault", required=True, help="Path to the encrypted vault file")
@click.option("--password", envvar="PAN_VAULT_PASSWORD", prompt=True, hide_input=True)
def token_list(vault, password):
    """List all tokens in the vault (PANs are masked)."""
    try:
        v = RandomTokenVault(vault, password=password)
        for tok, pan in v._data.items():
            masked = pan[:6] + "****" + pan[-4:]
            click.echo(f"{tok}  {masked}")
        click.echo(f"\n{len(v)} token(s) in vault", err=True)
    except VaultCorruptedError as e:
        click.echo(f"Vault error: {e}", err=True)
        sys.exit(1)


# ---------------------------------------------------------------------------
# FPE subcommands
# ---------------------------------------------------------------------------

@main.group()
def fpe():
    """Format-preserving encryption (stateless, no vault file needed)."""
    pass


def _load_fpe(key_hex: str, tweak_hex: str, preserve_bin: bool, preserve_luhn: bool) -> FPETokenizer:
    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        click.echo("Error: key must be a valid hex string (32, 48, or 64 hex chars)", err=True)
        sys.exit(1)

    try:
        tweak = bytes.fromhex(tweak_hex)
    except ValueError:
        click.echo("Error: tweak must be a valid hex string (14 hex chars = 7 bytes)", err=True)
        sys.exit(1)

    return FPETokenizer(key, tweak, preserve_bin=preserve_bin, preserve_luhn=preserve_luhn)


@fpe.command("tokenize")
@click.argument("pan")
@click.option("--key", envvar="PAN_FPE_KEY", required=True, help="AES key as hex (32, 48, or 64 chars)")
@click.option("--tweak", envvar="PAN_FPE_TWEAK", required=True, help="7-byte tweak as 14 hex chars")
@click.option("--no-preserve-bin", is_flag=True, default=False, help="Encrypt the BIN too")
@click.option("--no-preserve-luhn", is_flag=True, default=False, help="Don't fix the Luhn check digit")
def fpe_tokenize(pan, key, tweak, no_preserve_bin, no_preserve_luhn):
    """Tokenize a PAN using format-preserving encryption."""
    try:
        tok = _load_fpe(key, tweak, not no_preserve_bin, not no_preserve_luhn)
        click.echo(tok.tokenize(pan))
    except InvalidPANError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@fpe.command("detokenize")
@click.argument("token_value")
@click.option("--key", envvar="PAN_FPE_KEY", required=True, help="AES key as hex")
@click.option("--tweak", envvar="PAN_FPE_TWEAK", required=True, help="7-byte tweak as 14 hex chars")
@click.option("--no-preserve-bin", is_flag=True, default=False)
@click.option("--no-preserve-luhn", is_flag=True, default=False)
def fpe_detokenize(token_value, key, tweak, no_preserve_bin, no_preserve_luhn):
    """Recover original PAN from a format-preserved token."""
    try:
        tok = _load_fpe(key, tweak, not no_preserve_bin, not no_preserve_luhn)
        click.echo(tok.detokenize(token_value))
    except ValueError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


@fpe.command("keygen")
def fpe_keygen():
    """Generate a random AES-256 key and tweak for FPE."""
    key = os.urandom(32).hex()
    tweak = os.urandom(7).hex()
    click.echo(f"Key:   {key}")
    click.echo(f"Tweak: {tweak}")
    click.echo("\nStore these safely. Anyone with key+tweak can detokenize.", err=True)
