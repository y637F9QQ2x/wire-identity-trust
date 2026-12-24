"""The wire-identity-trust verdict."""

from __future__ import annotations

import pytest

from wire_identity_trust.core.errors import AnalysisCancelled, ParseError
from wire_identity_trust.core.slice import MAX_SLICE_NODES
from wire_identity_trust.core.verdict import (IMPERSONATION_GUARDED, INDETERMINATE_TRUNCATED,
                                              MAX_IMPERSONATION_SITES, NO_WIRE_IDENTITY, SCREEN_CAP_WARNING,
                                              SCREEN_NO_WIRE_WARNING, SCREEN_WARNING, WIRE_IDENTITY_TRUSTED, flag)


def test_non_dict_data_raises():
    with pytest.raises(ParseError):
        flag(["not", "a", "dict"])


def test_no_wire_identity_when_slice_is_local():
    result = flag({"authz_slice": [{"node": "tok", "source_kind": "impersonation_token"}]})
    assert result.verdict == NO_WIRE_IDENTITY and not result.flagged
    assert result.cwe == () and result.confidence == "n/a"
    assert result.wire_source is None


def test_wire_identity_trusted_when_no_impersonation_on_path():
    result = flag({
        "handler": "ExampleSvc::QueryProcess",
        "handler_addr": 0x401000,
        "authz_slice": [
            {"node": "pid", "source_kind": "in_pid", "addr": 0x401020},
            {"node": "check", "source_kind": "local_var", "decision": True, "addr": 0x401080},
        ],
    })
    assert result.verdict == WIRE_IDENTITY_TRUSTED and result.flagged
    assert result.wire_source.source.kind == "in_pid"
    assert result.decision_node == "check" and result.decision_addr == 0x401080
    assert result.impersonation_present is False
    assert set(result.cwe) == {"CWE-807", "CWE-290", "CWE-441"}
    assert result.confidence == "high"  # severity 4 + known decision site


def test_impersonation_guarded_when_on_path():
    result = flag({
        "authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
        "impersonation_sites": [{"api": "RpcImpersonateClient", "addr": 0x10, "on_path": True}],
    })
    assert result.verdict == IMPERSONATION_GUARDED and not result.flagged
    assert result.impersonation_present and result.impersonation_anywhere
    assert result.cwe == ()


def test_impersonation_off_path_still_flags_and_warns():
    result = flag({
        "authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
        "impersonation_sites": [{"api": "CoImpersonateClient", "addr": 0x10, "on_path": False}],
    })
    assert result.verdict == WIRE_IDENTITY_TRUSTED
    assert result.impersonation_anywhere and not result.impersonation_present
    assert any("none lies on the deciding path" in w for w in result.warnings)


def test_missing_on_path_flag_is_conservative_and_warns():
    result = flag({
        "authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
        "impersonation_sites": [{"api": "RpcImpersonateClient", "addr": 0x10}],
    })
    assert result.verdict == WIRE_IDENTITY_TRUSTED  # no proof it is on the path
    assert any("did not say whether" in w for w in result.warnings)


def test_impersonation_sites_must_be_a_list():
    with pytest.raises(ParseError):
        flag({"authz_slice": [], "impersonation_sites": {"api": "x"}})


def test_impersonation_site_must_be_an_object():
    with pytest.raises(ParseError) as info:
        flag({"authz_slice": [], "impersonation_sites": ["bad"]})
    assert info.value.offset == 0


def test_confidence_medium_for_mid_severity_source():
    result = flag({"authz_slice": [{"node": "s", "source_kind": "in_string"}]})  # severity 3
    assert result.verdict == WIRE_IDENTITY_TRUSTED and result.confidence == "medium"


def test_confidence_low_for_weak_source_without_site():
    result = flag({"authz_slice": [{"node": "h", "source_kind": "in_handle"}]})  # severity 2, decision = first node
    # decision_node defaults to the handle node, which counts as a known site, so severity gates it to low
    assert result.verdict == WIRE_IDENTITY_TRUSTED and result.confidence == "low"


def test_handler_defaults():
    result = flag({"authz_slice": []})
    assert result.handler == "handler" and result.handler_addr is None


def test_handler_addr_parsed_from_string():
    result = flag({"authz_slice": [], "handler_addr": "0x1234"})
    assert result.handler_addr == 0x1234


def test_impersonation_sites_cap_warns():
    sites = [{"api": "RpcImpersonateClient", "on_path": False} for _ in range(MAX_IMPERSONATION_SITES + 3)]
    result = flag({"authz_slice": [{"node": "pid", "source_kind": "in_pid"}], "impersonation_sites": sites})
    assert len(result.impersonation_sites) == MAX_IMPERSONATION_SITES
    assert any("at least" in w for w in result.warnings)


def test_api_label_defaults_when_missing():
    result = flag({"authz_slice": [], "impersonation_sites": [{"on_path": True}]})
    assert result.impersonation_sites[0].api == "impersonation"


def test_truncated_slice_without_wire_source_is_indeterminate_not_safe():
    # Regression (finding 3): a wire source past the cap must not read as a clean no-wire-identity.
    big = [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 1)]
    result = flag({"authz_slice": big})
    assert result.verdict == INDETERMINATE_TRUNCATED and result.indeterminate
    assert not result.flagged and result.cwe == () and result.confidence == "indeterminate"
    assert any("withheld (indeterminate)" in w for w in result.warnings)


def test_truncated_impersonation_sites_withhold_the_dangerous_verdict():
    # Regression (finding 6): an on-path guard past the cap must not leave a false confused-deputy hit.
    sites = [{"on_path": False} for _ in range(MAX_IMPERSONATION_SITES + 1)]
    result = flag({"authz_slice": [{"source_kind": "in_pid"}], "impersonation_sites": sites})
    assert result.verdict == INDETERMINATE_TRUNCATED and result.indeterminate
    assert result.impersonation_truncated is True
    assert any("site cap" in w for w in result.warnings)


def test_impersonation_guarded_survives_truncation():
    # A positive finding (an on-path guard already seen) is not weakened by truncation.
    sites = [{"api": "RpcImpersonateClient", "on_path": True}]
    sites += [{"on_path": False} for _ in range(MAX_IMPERSONATION_SITES)]
    result = flag({"authz_slice": [{"source_kind": "in_pid"}], "impersonation_sites": sites})
    assert result.verdict == IMPERSONATION_GUARDED
    assert result.impersonation_truncated is True


def test_untruncated_inputs_set_impersonation_truncated_false():
    result = flag({"authz_slice": [{"source_kind": "in_pid"}],
                   "impersonation_sites": [{"on_path": False}]})
    assert result.impersonation_truncated is False
    assert result.verdict == WIRE_IDENTITY_TRUSTED


def test_should_cancel_interrupts_the_slice_phase():
    # Regression (finding 7): flag honors the cancellation poll on its hot path.
    with pytest.raises(AnalysisCancelled):
        flag({"authz_slice": [{"source_kind": "in_pid"}]}, should_cancel=lambda: True)


def test_should_cancel_interrupts_the_impersonation_phase():
    calls = {"n": 0}

    def cancel():
        # let the (empty) slice phase pass, then cancel once the impersonation phase polls
        calls["n"] += 1
        return calls["n"] > 1

    with pytest.raises(AnalysisCancelled):
        flag({"authz_slice": [], "impersonation_sites": [{"on_path": False}]}, should_cancel=cancel)


def test_should_cancel_poll_runs_through_both_loops_without_cancelling():
    # A supplied-but-never-true poll is exercised on both hot paths and does not interrupt.
    result = flag({"authz_slice": [{"source_kind": "in_pid"}, {"source_kind": "local_var"}],
                   "impersonation_sites": [{"on_path": False}, {"api": "x", "on_path": False}]},
                  should_cancel=lambda: False)
    assert result.verdict == WIRE_IDENTITY_TRUSTED


def test_handler_addr_out_of_range_is_dropped():
    # Regression (finding 1): a monster handler address string never reaches the verdict as a huge int.
    result = flag({"authz_slice": [], "handler_addr": "0x" + "f" * 4000})
    assert result.handler_addr is None


@pytest.mark.parametrize("value", ["false", "no", "0", "true", "yes", 2, "0x10", [True]])
def test_string_on_path_flag_does_not_count_as_on_path(value):
    # Regression (A-A2): {"on_path": "false"} used to be bool("false") == True, which flipped a
    # wire-identity-trusted finding to impersonation-guarded with no warning.
    result = flag({"authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
                   "impersonation_sites": [{"api": "RpcImpersonateClient", "on_path": value}]})
    assert result.impersonation_present is False
    assert result.verdict == WIRE_IDENTITY_TRUSTED
    assert result.impersonation_sites[0].on_path is False
    assert any("not a boolean" in w and w.startswith("1 ") for w in result.warnings)


@pytest.mark.parametrize("value, expected", [(True, True), (1, True), (False, False), (0, False)])
def test_real_boolean_on_path_flags_are_read(value, expected):
    result = flag({"authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
                   "impersonation_sites": [{"api": "RpcImpersonateClient", "on_path": value}]})
    assert result.impersonation_present is expected
    assert not any("not a boolean" in w for w in result.warnings)


def test_a_none_on_path_falls_through_to_a_later_alias():
    # Regression (A-A3): a None under the first alias must not hide a usable later alias.
    result = flag({"authz_slice": [{"node": "pid", "source_kind": "in_pid"}],
                   "impersonation_sites": [{"api": "RpcImpersonateClient", "on_path": None, "onpath": True}]})
    assert result.verdict == IMPERSONATION_GUARDED


# --- coarse screen

_SCREEN_TRUSTED = {
    "handler": "f",
    "handler_addr": 0x1000,
    "authz_decision_site": {"node": "f", "addr": 0x1000},
    "authz_slice": [{"node": "GetNamedPipeClientProcessId", "source_kind": "named_pipe_client_pid",
                     "addr": 0x2000}],
    "impersonation_sites": [],
}


def test_screen_facts_cap_confidence_at_low_and_warn():
    precise = flag(dict(_SCREEN_TRUSTED))
    assert precise.verdict == WIRE_IDENTITY_TRUSTED and precise.confidence == "high" and precise.screen is False
    assert SCREEN_WARNING not in precise.warnings
    screened = flag(dict(_SCREEN_TRUSTED, screen=True))
    assert screened.verdict == WIRE_IDENTITY_TRUSTED  # verdict string unchanged
    assert screened.confidence == "low" and screened.screen is True
    assert SCREEN_WARNING in screened.warnings and SCREEN_NO_WIRE_WARNING not in screened.warnings


def test_screen_guarded_confidence_is_capped_too():
    data = dict(_SCREEN_TRUSTED, screen=True,
                impersonation_sites=[{"api": "RpcImpersonateClient", "addr": 0x2100, "on_path": True}])
    result = flag(data)
    assert result.verdict == "impersonation-guarded" and result.confidence == "low"


def test_screen_no_wire_identity_warns_that_inputs_are_invisible():
    result = flag({"authz_slice": [], "screen": True})
    assert result.verdict == NO_WIRE_IDENTITY and result.confidence == "n/a"
    assert SCREEN_WARNING in result.warnings and SCREEN_NO_WIRE_WARNING in result.warnings


@pytest.mark.parametrize("value", [False, None, 1, "true", "yes"])
def test_only_a_real_true_screen_key_marks_a_screen(value):
    # Fact tables from other producers (which never set the key, or set it oddly) keep their confidence.
    result = flag(dict(_SCREEN_TRUSTED, screen=value))
    assert result.screen is False and result.confidence == "high"
    assert SCREEN_WARNING not in result.warnings


def test_screen_cap_warning_appears_only_when_the_cap_lowered_the_confidence():
    capped = flag(dict(_SCREEN_TRUSTED, screen=True))
    assert capped.confidence == "low" and SCREEN_CAP_WARNING in capped.warnings
    no_wire = flag({"authz_slice": [], "screen": True})
    assert no_wire.confidence == "n/a"
    assert SCREEN_WARNING in no_wire.warnings and SCREEN_CAP_WARNING not in no_wire.warnings
    assert not any("capped" in w for w in no_wire.warnings)


def test_screen_truncated_verdict_does_not_claim_a_cap():
    nodes = [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 1)]
    result = flag({"authz_slice": nodes, "screen": True})
    assert result.verdict == INDETERMINATE_TRUNCATED and result.confidence == "indeterminate"
    assert SCREEN_WARNING in result.warnings and SCREEN_CAP_WARNING not in result.warnings
    assert not any("capped" in w for w in result.warnings)
