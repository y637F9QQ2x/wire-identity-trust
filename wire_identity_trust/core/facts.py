"""Dependency-free helpers for reading a supplied fact dict safely.

Both the slice analysis and the verdict read addresses and keyed values out of
the fact dict the caller supplies.  Centralizing that here keeps one definition
of what a plausible address is, so no out-of-range integer can ever reach the
orchestrator result dict (where it would make ``json.dumps`` raise), and so a
zero-padded decimal address is read rather than silently dropped.
"""

from __future__ import annotations

from typing import Optional, Tuple

__all__ = ["MAX_ADDRESS", "as_address", "first_present"]

#: Addresses are 64-bit.  A value outside ``[0, 2**64)`` is not a real address and is dropped.
#: This also bounds the magnitude of every integer that reaches the result dict: a crafted
#: power-of-two-base address string (``"0x" + "f" * 4000``) parses to a huge Python int because
#: CPython's integer-string digit limit exempts power-of-two bases, but the bound below drops it
#: before it can reach ``json.dumps`` and raise ``ValueError``.
MAX_ADDRESS = (1 << 64) - 1


def _parse_int_string(text: str) -> Optional[int]:
    """``text`` as an int: base-0 first (so ``0x`` / ``0o`` / ``0b`` work), then plain decimal.

    The decimal fallback is what lets a zero-padded decimal such as ``"0123"`` parse (base 0
    forbids a leading zero).  An over-long decimal string raises ``ValueError`` from the digit
    limit and is reported as unparseable rather than crashing.
    """
    try:
        return int(text, 0)
    except ValueError:
        pass
    try:
        return int(text, 10)
    except ValueError:
        return None


def as_address(value: object) -> Optional[int]:
    """``value`` as a plausible address int, or ``None``.  Never raises.

    Accepts an int, or a base-0 / decimal string.  Any value outside the 64-bit
    address range is dropped, so no out-of-range integer leaves this function.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_ADDRESS else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        parsed = _parse_int_string(text)
        if parsed is None:
            return None
        return parsed if 0 <= parsed <= MAX_ADDRESS else None
    return None


def first_present(mapping: dict, keys: Tuple[str, ...]) -> object:
    """The value of the first key in ``keys`` that ``mapping`` holds, else ``None``."""
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None
