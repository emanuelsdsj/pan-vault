class InvalidPANError(ValueError):
    """Raised when the input doesn't look like a valid PAN."""
    pass


class TokenNotFoundError(KeyError):
    """Raised when a token has no corresponding PAN in the vault."""
    pass


class VaultCorruptedError(Exception):
    """Raised when the vault file can't be decrypted or parsed."""
    pass
