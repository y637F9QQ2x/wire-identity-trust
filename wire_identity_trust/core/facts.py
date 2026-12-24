"""Dependency-free helpers for reading a supplied fact dict safely.

Both the slice analysis and the verdict read addresses and keyed values out of
the fact dict the caller supplies.  Centralizing that here keeps one definition
of what a plausible address is, so no out-of-range integer can ever reach the
result dict of ``report.to_dict`` (where it would make ``json.dumps`` raise),
and so a zero-padded decimal address is read rather than silently dropped.
"""

from __future__ import annotations

from typing import Optional, Tuple

__all__ = ["MAX_ADDRESS", "as_address", "as_flag", "first_present"]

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
    """The value of the first key in ``keys`` that ``mapping`` holds with a non-``None`` value, else ``None``.

    A key whose value is ``None`` is skipped, so ``{"source_kind": None, "kind": "in_pid"}``
    reads the usable later alias instead of silently dropping it.
    """
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return None


def as_flag(value: object) -> Optional[bool]:
    """``value`` as a boolean flag, or ``None`` when it is not a real boolean.  Never raises.

    Only ``True`` / ``False`` and the integers ``0`` / ``1`` are read.  Anything else (the
    string ``"false"``, ``"no"``, ``"0"``, a float, a list) returns ``None`` so the caller can
    warn instead of letting ``bool()`` read a non-empty string as true.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None
