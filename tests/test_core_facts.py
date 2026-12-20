"""Address and keyed-value parsing shared by the slice analysis and the verdict."""

from __future__ import annotations

import json

from wire_identity_trust.core.facts import MAX_ADDRESS, as_address, first_present


def test_plain_ints_and_base0_strings():
    assert as_address(0) == 0
    assert as_address(0x401000) == 0x401000
    assert as_address("0x401000") == 0x401000
    assert as_address("0o17") == 0o17
    assert as_address("0b1010") == 0b1010
    assert as_address(" 0x20 ") == 0x20


def test_bool_and_non_numeric_and_empty_are_none():
    assert as_address(True) is None  # a bool is not an address
    assert as_address(False) is None
    assert as_address("not-a-number") is None
    assert as_address("") is None
    assert as_address("   ") is None
    assert as_address(None) is None
    assert as_address([1]) is None
    assert as_address(3.14) is None


def test_leading_zero_decimal_is_read_not_dropped():
    # Regression: base-0 rejects a leading-zero decimal; the decimal fallback reads it.
    assert as_address("0123") == 123
    assert as_address("08") == 8
    assert as_address("017") == 17
    assert as_address("00") == 0


def test_out_of_range_integers_are_dropped():
    assert as_address(MAX_ADDRESS) == MAX_ADDRESS
    assert as_address(MAX_ADDRESS + 1) is None
    assert as_address(2 ** 70) is None
    assert as_address(-1) is None


def test_huge_power_of_two_base_string_is_bounded_and_json_safe():
    # Regression (finding 1): a ~4000-char hex string bypasses CPython's int-string digit limit and
    # parses to a 5000+ digit int.  as_address must drop it so no such int reaches json.dumps.
    monster = "0x" + "f" * 4000
    assert as_address(monster) is None
    assert as_address("0o" + "7" * 4000) is None
    assert as_address("0b" + "1" * 4000) is None
    # the decimal form is already rejected by the digit limit, but must still never raise
    assert as_address("9" * 5000) is None
    # the result of as_address is always json-serializable
    assert json.dumps({"addr": as_address(monster)}) == '{"addr": null}'


def test_first_present_returns_first_match_else_none():
    assert first_present({"b": 2, "a": 1}, ("a", "b")) == 1
    assert first_present({"b": 2}, ("a", "b")) == 2
    assert first_present({"c": 3}, ("a", "b")) is None
    assert first_present({}, ("a",)) is None
    assert first_present({"a": None}, ("a", "b")) is None  # present but None
