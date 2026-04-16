"""
Luhn algorithm — the checksum behind every card number.

Every PAN ends with a check digit computed by this algorithm. Before tokenizing
anything, we validate the input is actually a plausible card number. Not a
security check — just sanity. A random 16-digit string fails Luhn ~90% of the
time, so it's a useful filter.
"""


def luhn_check(pan: str) -> bool:
    """Return True if PAN passes the Luhn check."""
    digits = [int(d) for d in pan if d.isdigit()]
    if len(digits) < 12 or len(digits) > 19:
        return False

    total = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit

    return total % 10 == 0


def luhn_generate(partial: str) -> str:
    """Append the correct Luhn check digit to a partial PAN."""
    digits = [int(d) for d in partial if d.isdigit()]

    # Calculate what check digit makes the total divisible by 10
    total = 0
    for i, digit in enumerate(reversed(digits)):
        # Position 0 (rightmost so far) will become position 1 after adding check digit
        if i % 2 == 0:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit

    check = (10 - (total % 10)) % 10
    return partial + str(check)
