"""Source-kind classification."""

from __future__ import annotations

import pytest

from wire_identity_trust.core.errors import ParseError
from wire_identity_trust.core.sources import (LOCAL, UNKNOWN, WIRE, canonical_kinds, classify, is_wire_identity,
                                              local_kinds, wire_kinds)


@pytest.mark.parametrize("raw, canonical", [
    ("in_pid", "in_pid"),
    ("PID", "in_pid"),
    ("process id", "in_pid"),
    ("[in] SID", "in_sid"),
    ("sidParam", "in_sid"),
    ("RpcServerInqCallAttributes ClientPID", "client_pid"),
    ("clientPid", "client_pid"),
    ("GetNamedPipeClientProcessId", "named_pipe_client_pid"),
    ("buffer_field", "buffer_field"),
    ("request buffer", "buffer_field"),
    ("in_handle", "in_handle"),
    ("in string", "in_string"),
])
def test_wire_kinds_classify(raw, canonical):
    kind = classify(raw)
    assert kind.kind == canonical and kind.category == WIRE and kind.is_wire
    assert kind.severity >= 1 and kind.label and kind.detail
    assert is_wire_identity(raw)


@pytest.mark.parametrize("raw, canonical", [
    ("impersonation_token", "impersonation_token"),
    ("client token", "impersonation_token"),
    ("OpenThreadToken", "impersonation_token"),
    ("server identity", "server_identity"),
    ("GetCurrentProcessId", "server_identity"),
    ("kernel_verified", "kernel_verified"),
    ("constant", "constant"),
    ("local var", "local_var"),
])
def test_local_kinds_classify(raw, canonical):
    kind = classify(raw)
    assert kind.kind == canonical and kind.category == LOCAL and not kind.is_wire
    assert kind.severity == 0
    assert not is_wire_identity(raw)


def test_unknown_kind():
    kind = classify("something odd")
    assert kind.category == UNKNOWN and not kind.is_wire and kind.severity == 0
    assert kind.kind == "something odd"


def test_empty_string_is_unknown_unspecified():
    kind = classify("")
    assert kind.category == UNKNOWN and kind.kind == "unspecified"


def test_classify_rejects_non_strings():
    for bad in (None, 7, [], {}):
        with pytest.raises(ParseError):
            classify(bad)


def test_is_wire_identity_is_false_for_non_strings():
    assert is_wire_identity(None) is False
    assert is_wire_identity(5) is False


def test_kind_tables_are_consistent():
    wire = wire_kinds()
    local = local_kinds()
    allk = canonical_kinds()
    assert set(wire) | set(local) == set(allk)
    assert all(k.category == WIRE for k in wire) and all(k.category == LOCAL for k in local)
    # wire kinds come first, strongest severity first
    assert allk[0].category == WIRE
    severities = [k.severity for k in wire]
    assert severities == sorted(severities, reverse=True)
    assert len({k.kind for k in allk}) == len(allk)  # no duplicate canonical names
