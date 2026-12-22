"""Backward-slice analysis."""

from __future__ import annotations

import pytest

from wire_identity_trust.core.errors import AnalysisCancelled, ParseError
from wire_identity_trust.core.slice import MAX_SLICE_NODES, analyze_slice


def test_empty_and_none_slices():
    for raw in (None, [], ()):
        analysis = analyze_slice(raw)
        assert analysis.total_nodes == 0 and not analysis.reaches_wire
        assert analysis.decision_node is None and analysis.decision_addr is None
        assert analysis.primary_wire is None


def test_non_list_slice_raises():
    with pytest.raises(ParseError):
        analyze_slice({"node": "x"})


def test_non_dict_node_raises_with_index():
    with pytest.raises(ParseError) as info:
        analyze_slice([{"node": "ok", "source_kind": "in_pid"}, "bad"])
    assert info.value.offset == 1


def test_classifies_and_separates_sources():
    analysis = analyze_slice([
        {"node": "a", "source_kind": "in_pid", "addr": 0x1000},
        {"node": "b", "source_kind": "impersonation_token"},
        {"node": "c", "source_kind": "mystery"},
    ])
    assert analysis.reaches_wire
    assert [n.node for n in analysis.wire_sources] == ["a"]
    assert [n.node for n in analysis.local_sources] == ["b"]
    assert [n.node for n in analysis.unknown_sources] == ["c"]
    assert analysis.wire_sources[0].addr == 0x1000


def test_primary_wire_picks_highest_severity():
    analysis = analyze_slice([
        {"node": "handle", "source_kind": "in_handle"},   # severity 2
        {"node": "pid", "source_kind": "in_pid"},          # severity 4
        {"node": "buf", "source_kind": "buffer_field"},    # severity 5
    ])
    assert analysis.primary_wire.node == "buf"


def test_primary_wire_ties_keep_first_in_order():
    analysis = analyze_slice([
        {"node": "sid1", "source_kind": "in_sid"},   # severity 5
        {"node": "buf", "source_kind": "buffer_field"},  # severity 5
    ])
    assert analysis.primary_wire.node == "sid1"


def test_decision_from_flagged_node():
    analysis = analyze_slice([
        {"node": "src", "source_kind": "in_pid"},
        {"node": "check", "source_kind": "local_var", "addr": 0x2000, "decision": True},
    ])
    assert analysis.decision_node == "check" and analysis.decision_addr == 0x2000


def test_decision_defaults_to_first_node():
    analysis = analyze_slice([{"node": "root", "source_kind": "in_pid", "addr": 0x10}])
    assert analysis.decision_node == "root" and analysis.decision_addr == 0x10


def test_explicit_decision_site_string():
    analysis = analyze_slice([{"node": "x", "source_kind": "in_pid"}], decision_site="AccessCheck")
    assert analysis.decision_node == "AccessCheck"


def test_explicit_decision_site_int_and_dict():
    analysis = analyze_slice([{"node": "x", "source_kind": "in_pid"}], decision_site=0x4000)
    assert analysis.decision_addr == 0x4000 and analysis.decision_node is None
    analysis = analyze_slice([{"node": "x", "source_kind": "in_pid"}],
                             decision_site={"node": "sink", "addr": "0x50"})
    assert analysis.decision_node == "sink" and analysis.decision_addr == 0x50


def test_empty_decision_dict_falls_back_to_slice():
    analysis = analyze_slice([{"node": "root", "source_kind": "in_pid"}], decision_site={})
    assert analysis.decision_node == "root"


def test_node_without_label_gets_a_synthetic_name():
    analysis = analyze_slice([{"source_kind": "in_pid"}])
    assert analysis.nodes[0].node == "node_0"


def test_bad_address_is_ignored():
    analysis = analyze_slice([{"node": "x", "source_kind": "in_pid", "addr": "not-a-number"}])
    assert analysis.nodes[0].addr is None


def test_truncation_warns_and_counts_at_least():
    big = [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 5)]
    analysis = analyze_slice(big)
    assert analysis.truncated and analysis.total_nodes == MAX_SLICE_NODES + 5
    assert len(analysis.nodes) == MAX_SLICE_NODES
    assert any("at least" in w for w in analysis.warnings)


def test_slice_node_is_wire_property():
    analysis = analyze_slice([{"node": "pid", "source_kind": "in_pid"},
                              {"node": "tok", "source_kind": "impersonation_token"}])
    by_name = {n.node: n for n in analysis.nodes}
    assert by_name["pid"].is_wire is True
    assert by_name["tok"].is_wire is False


def test_alternate_key_names():
    analysis = analyze_slice([{"var": "v1", "kind": "in_pid", "address": 0x80}])
    assert analysis.wire_sources[0].node == "v1" and analysis.wire_sources[0].addr == 0x80


def test_should_cancel_interrupts_the_analysis():
    # Regression (finding 7): the cancellation poll is wired into the hot path, not dead code.
    with pytest.raises(AnalysisCancelled):
        analyze_slice([{"node": "x", "source_kind": "in_pid"}], should_cancel=lambda: True)


def test_should_cancel_false_runs_normally():
    analysis = analyze_slice([{"node": "x", "source_kind": "in_pid"}], should_cancel=lambda: False)
    assert analysis.reaches_wire


def test_huge_hex_address_string_is_dropped_not_crashing():
    # Regression (finding 1): a monster power-of-two-base address string must not survive into a node.
    analysis = analyze_slice([{"node": "x", "source_kind": "in_sid", "addr": "0x" + "f" * 4000}])
    assert analysis.nodes[0].addr is None


def test_zero_padded_decimal_address_is_parsed():
    # Regression (finding 4): a leading-zero decimal address is read, not silently dropped.
    analysis = analyze_slice([{"node": "x", "source_kind": "in_sid", "addr": "0123"}])
    assert analysis.nodes[0].addr == 123


@pytest.mark.parametrize("value", ["false", "no", "0", 2, [1]])
def test_string_decision_flag_is_not_chosen_as_the_decision_site(value):
    # Regression (A-A2): {"decision": "false"} used to be bool("false") == True.
    analysis = analyze_slice([{"node": "first", "source_kind": "local_var"},
                              {"node": "bogus", "source_kind": "local_var", "decision": value},
                              {"node": "real", "source_kind": "local_var", "decision": True}])
    assert analysis.decision_node == "real"
    assert any("decision flag that is not a boolean" in w and w.startswith("1 ") for w in analysis.warnings)


@pytest.mark.parametrize("value", [123, None, ["in_pid"], {"kind": "in_pid"}, 1.5, True])
def test_non_string_source_kind_is_warned_not_silently_dropped(value):
    # Regression (A-A3): a non-string or null source kind became "unspecified" with no warning.
    analysis = analyze_slice([{"node": "x", "source_kind": value}, {"node": "y", "source_kind": value}])
    assert not analysis.reaches_wire
    assert all(n.source.kind == "unspecified" for n in analysis.nodes)
    assert any("2 slice node(s) gave a source kind that is not a string" in w for w in analysis.warnings)


def test_missing_source_kind_is_not_warned_as_malformed():
    analysis = analyze_slice([{"node": "x"}])
    assert not any("not a string" in w for w in analysis.warnings)


def test_none_source_kind_falls_through_to_a_usable_later_alias():
    # Regression (A-A3): {"source_kind": None, "kind": "in_pid"} dropped the in_pid wire source.
    analysis = analyze_slice([{"node": "pid", "source_kind": None, "kind": "in_pid"}])
    assert analysis.reaches_wire and analysis.primary_wire.source.kind == "in_pid"
    assert not any("not a string" in w for w in analysis.warnings)


def test_malformed_counts_say_at_least_when_truncated():
    raw = [{"node": f"n{i}", "source_kind": 7} for i in range(MAX_SLICE_NODES + 3)]
    analysis = analyze_slice(raw)
    assert analysis.truncated
    assert any(w.startswith(f"at least {MAX_SLICE_NODES} slice node(s) gave a source kind") for w in analysis.warnings)
