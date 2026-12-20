"""Mutation fuzzing: malformed facts only ever raise ParseError (or a plain argument error), never crash."""

from __future__ import annotations

import json
import os
import random
import time

import pytest

from wire_identity_trust.core.errors import ParseError
from wire_identity_trust.core.report import markdown, plaintext, source_reference, to_dict
from wire_identity_trust.core.slice import analyze_slice
from wire_identity_trust.core.sources import classify, is_wire_identity
from wire_identity_trust.core.verdict import flag

ITERATIONS = 2500
#: Opt-in clock bound; the work and every functional assertion run either way.
PERF = os.environ.get("WIRE_IDENTITY_TRUST_PERF") == "1"

_KIND_POOL = ("in_pid", "in_sid", "in_string", "in_handle", "client_pid", "named_pipe_client_pid",
              "buffer_field", "impersonation_token", "server_identity", "constant", "local_var",
              "PID", "sid", "", "mystery", "RpcServerInqCallAttributes ClientPID", 123, None, [], {"x": 1})
_KEY_POOL = ("node", "source_kind", "kind", "source", "addr", "address", "decision", "is_decision",
             "var", "name", "junk")
_VALUE_POOL = (0, 1, -1, 0x401000, "0x10", "sub_1000", "", "not-a-number", None, True, False, [1, 2], {"a": 1},
               3.14, 2 ** 70)


def _rand_value(rng: random.Random):
    return rng.choice(_VALUE_POOL)


def _rand_node(rng: random.Random):
    shape = rng.random()
    if shape < 0.1:
        return rng.choice(("string", 5, None, [1], True))  # not a dict
    node = {}
    for _ in range(rng.randint(0, 5)):
        key = rng.choice(_KEY_POOL)
        if key in ("source_kind", "kind", "source"):
            node[key] = rng.choice(_KIND_POOL)
        else:
            node[key] = _rand_value(rng)
    return node


def _rand_slice(rng: random.Random):
    length = rng.randint(0, 8)
    return [_rand_node(rng) for _ in range(length)]


def _rand_imp(rng: random.Random):
    shape = rng.random()
    if shape < 0.1:
        return rng.choice(("x", 1, None, []))
    site = {}
    for _ in range(rng.randint(0, 4)):
        key = rng.choice(("api", "name", "addr", "address", "on_path", "junk"))
        site[key] = _rand_value(rng)
    return site


def _rand_data(rng: random.Random):
    shape = rng.random()
    if shape < 0.08:
        return rng.choice(("not a dict", 7, None, [1, 2, 3]))
    data = {}
    if rng.random() < 0.9:
        data["authz_slice"] = _rand_slice(rng)
    else:
        data["authz_slice"] = rng.choice(("bad", 5, {"x": 1}, None))
    if rng.random() < 0.6:
        data["impersonation_sites"] = [_rand_imp(rng) for _ in range(rng.randint(0, 4))]
    elif rng.random() < 0.3:
        data["impersonation_sites"] = rng.choice(("bad", 9, {"a": 1}))
    if rng.random() < 0.5:
        data["handler"] = rng.choice(("Svc::Op", "", 5, None, "a|b*c"))
    if rng.random() < 0.5:
        data["handler_addr"] = rng.choice((0x1000, "0x20", "bad", None, []))
    if rng.random() < 0.3:
        data["authz_decision_site"] = rng.choice(({"node": "s", "addr": "0x5"}, "sink", 0x80, {}, None, 7))
    return data


ALLOWED = (ParseError, TypeError, ValueError)


def test_fuzz_classify_never_crashes():
    rng = random.Random(1)
    for _ in range(ITERATIONS):
        raw = rng.choice(_KIND_POOL)
        try:
            kind = classify(raw)
        except ParseError:
            assert not isinstance(raw, str)
            continue
        assert kind.category in ("wire", "local", "unknown")
        assert isinstance(is_wire_identity(raw), bool)


def test_fuzz_analyze_slice_only_raises_parse_error():
    rng = random.Random(2)
    for _ in range(ITERATIONS):
        raw = _rand_slice(rng) if rng.random() < 0.85 else rng.choice(("bad", 5, {"x": 1}, None))
        try:
            analysis = analyze_slice(raw)
        except ParseError:
            continue
        assert len(analysis.nodes) <= analysis.total_nodes  # bounded, never more than supplied
        assert analysis.reaches_wire == bool(analysis.wire_sources)


def test_fuzz_flag_and_render_stay_bounded():
    rng = random.Random(3)
    longest = 0.0
    flagged = 0
    for _ in range(ITERATIONS):
        data = _rand_data(rng)
        started = time.process_time()
        try:
            result = flag(data)
        except ALLOWED:
            continue
        # Every produced verdict renders without raising, in all three forms.
        payload = to_dict(result)
        assert payload["verdict"] in ("wire-identity-trusted", "impersonation-guarded", "no-wire-identity",
                                      "indeterminate-truncated")
        assert json.dumps(payload)  # every produced result is JSON-serializable (no unbounded int)
        md = markdown(result)
        text = plaintext(result)
        assert md.endswith("\n") and text.endswith("\n")
        # Output is bounded by the input size (no runaway expansion).
        assert len(md) < 100_000 + 4000 * max(1, len(result.slice.nodes))
        if result.flagged:
            flagged += 1
            assert result.wire_source is not None and result.cwe
        longest = max(longest, time.process_time() - started)
    assert flagged > 0  # the generator reaches the flagged verdict sometimes
    if PERF:
        assert longest < 2.0


def test_source_reference_is_stable():
    assert source_reference() == source_reference()
