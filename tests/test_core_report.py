"""Rendering a verdict as a tool dict, Markdown and plain text."""

from __future__ import annotations

import json

from wire_identity_trust.core.apis import screen_facts
from wire_identity_trust.core.report import (markdown, plaintext, source_reference, to_dict, verdict_summary)
from wire_identity_trust.core.slice import MAX_SLICE_NODES
from wire_identity_trust.core.verdict import (INDETERMINATE_TRUNCATED, MAX_IMPERSONATION_SITES, NO_WIRE_IDENTITY,
                                              WIRE_IDENTITY_TRUSTED, flag)

FLAGGED = {
    "handler": "Svc::Op",
    "handler_addr": 0x401000,
    "authz_slice": [
        {"node": "pid_arg", "source_kind": "in_pid", "addr": 0x401020},
        {"node": "owner_cmp", "source_kind": "local_var", "decision": True, "addr": 0x401080},
    ],
    "impersonation_sites": [{"api": "RpcImpersonateClient", "addr": 0x401200, "on_path": False}],
}


def test_to_dict_has_the_contract_keys_first():
    data = to_dict(flag(FLAGGED))
    assert list(data)[:4] == ["wire_identity_source", "authz_decision_site", "impersonation_present", "verdict"]
    assert data["verdict"] == WIRE_IDENTITY_TRUSTED
    assert data["wire_identity_source"]["kind"] == "in_pid"
    assert data["authz_decision_site"] == {"node": "owner_cmp", "addr": 0x401080}
    assert data["impersonation_present"] is False
    assert data["impersonation_present_anywhere"] is True
    assert data["cwe"] == ["CWE-807", "CWE-290", "CWE-441"]
    assert data["wire_source_count"] == 1 and data["local_source_count"] == 1
    assert json.dumps(data)  # fully JSON-serializable


def test_to_dict_without_wire_source_or_site():
    data = to_dict(flag({"authz_slice": []}))
    assert data["wire_identity_source"] is None
    assert data["authz_decision_site"] is None
    assert data["verdict"] == NO_WIRE_IDENTITY
    assert data["cwe"] == []


def test_markdown_and_plaintext_contain_the_findings():
    result = flag(FLAGGED)
    md = markdown(result)
    text = plaintext(result)
    for body in (md, text):
        assert "Svc::Op" in body
        assert WIRE_IDENTITY_TRUSTED in body
        assert "in_pid" in body or "process-id" in body
    assert md.startswith("# Wire-Identity Trust Flagger")
    assert "CWE-807" in md
    assert "0x401200" in md  # impersonation site address rendered
    assert md.endswith("\n") and text.endswith("\n")


def test_markdown_escapes_handler_names():
    result = flag({"handler": "Ns::Fn|weird*name", "authz_slice": []})
    md = markdown(result)
    title = md.split("\n", 1)[0]
    assert "weird" in title
    assert "\\|weird" in title and "\\*name" in title  # pipe and asterisk backslash-escaped


def test_plaintext_without_wire_source():
    text = plaintext(flag({"authz_slice": [{"node": "x", "source_kind": "local_var"}]}))
    assert "none in the slice" in text


def test_verdict_summary_known_and_unknown():
    assert "confused-deputy" in verdict_summary(WIRE_IDENTITY_TRUSTED)
    assert verdict_summary("nonsense") == "Unrecognized verdict."


def test_source_reference_lists_every_kind():
    ref = source_reference()
    for kind in ("in_pid", "in_sid", "buffer_field", "client_pid", "impersonation_token", "constant"):
        assert f"`{kind}`" in ref
    assert ref.startswith("# Wire-Identity Trust Flagger")


def test_report_handles_truncated_slice_note():
    from wire_identity_trust.core.slice import MAX_SLICE_NODES

    data = {"authz_slice": [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 1)]}
    md = markdown(flag(data))
    assert "at least" in md


def test_warnings_appear_in_both_renderings():
    result = flag(FLAGGED)  # off-path impersonation produces a warning
    assert result.warnings
    assert "Warnings" in markdown(result) and "Warnings" in plaintext(result)


def test_to_dict_is_json_safe_with_a_monster_address():
    # Regression: a huge power-of-two-base address string must not make json.dumps raise.
    data = {"authz_slice": [{"node": "x", "source_kind": "in_sid", "addr": "0x" + "f" * 4000}],
            "handler_addr": "0o" + "7" * 4000}
    payload = to_dict(flag(data))
    assert json.dumps(payload)  # must not raise ValueError from the int-string digit limit
    assert payload["wire_identity_source"]["addr"] is None
    assert payload["handler_addr"] is None


def test_to_dict_exposes_impersonation_truncation_flag():
    # Regression: a machine-readable flag accompanies the dropped-site case.
    sites = [{"on_path": False} for _ in range(MAX_IMPERSONATION_SITES + 1)]
    payload = to_dict(flag({"authz_slice": [{"source_kind": "in_pid"}], "impersonation_sites": sites}))
    assert payload["impersonation_sites_truncated"] is True
    assert payload["verdict"] == INDETERMINATE_TRUNCATED
    untruncated = to_dict(flag({"authz_slice": [{"source_kind": "in_pid"}]}))
    assert untruncated["impersonation_sites_truncated"] is False


def test_indeterminate_verdict_renders_everywhere():
    big = {"authz_slice": [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 1)]}
    result = flag(big)
    assert result.verdict == INDETERMINATE_TRUNCATED
    assert "withheld" in verdict_summary(INDETERMINATE_TRUNCATED).lower()
    md = markdown(result)
    text = plaintext(result)
    assert INDETERMINATE_TRUNCATED in md and INDETERMINATE_TRUNCATED in text
    assert md.endswith("\n") and text.endswith("\n")


def test_truncated_slice_counts_print_at_least_and_total_stays_exact():
    # Regression: counts past the node cap are lower bounds and must say "at least".
    data = {"authz_slice": [{"node": f"n{i}", "source_kind": "local_var"} for i in range(MAX_SLICE_NODES + 7)]}
    result = flag(data)
    text = plaintext(result)
    md = markdown(result)
    assert f"Slice: {MAX_SLICE_NODES + 7} node(s); wire at least 0, local at least {MAX_SLICE_NODES}, " \
           "unknown at least 0" in text
    assert "per-category counts are lower bounds" in text
    assert f"| Slice nodes | {MAX_SLICE_NODES + 7} |" in md  # the exact total is not marked
    assert f"| Wire / local / unknown | at least 0 / at least {MAX_SLICE_NODES} / at least 0" in md
    payload = to_dict(result)
    assert payload["source_counts_at_least"] is True and payload["slice_node_count"] == MAX_SLICE_NODES + 7


def test_untruncated_counts_are_unmarked():
    result = flag(FLAGGED)
    assert "at least" not in plaintext(result).split("Warnings:")[0]
    assert "| Wire / local / unknown | 1 / 1 / 0 |" in markdown(result)
    assert to_dict(result)["source_counts_at_least"] is False


def test_truncated_impersonation_sites_print_at_least():
    sites = [{"on_path": False} for _ in range(MAX_IMPERSONATION_SITES + 2)]
    result = flag({"authz_slice": [{"source_kind": "in_pid"}], "impersonation_sites": sites})
    assert f"Impersonation sites: at least {MAX_IMPERSONATION_SITES}" in plaintext(result)
    assert f"| Impersonation sites | at least {MAX_IMPERSONATION_SITES} (truncated) |" in markdown(result)
    assert "Impersonation sites: at least" not in plaintext(flag(FLAGGED))


def test_screen_verdict_says_so_in_both_reports_and_keeps_the_dict_keys():
    screen = {"handler": "f", "handler_addr": 0x1000, "authz_decision_site": {"node": "f", "addr": 0x1000},
              "authz_slice": [{"node": "RpcServerInqCallAttributesW", "source_kind": "client_pid"}],
              "screen": True}
    result = flag(screen)
    assert "coarse call-graph screen" in plaintext(result)
    assert "coarse call-graph screen" in markdown(result)
    assert "(low confidence)" in markdown(result)
    precise = dict(screen)
    del precise["screen"]
    assert "coarse call-graph screen" not in plaintext(flag(precise))
    assert "coarse call-graph screen" not in markdown(flag(precise))
    # Screen and precise verdicts share one key set; the screen key tells them apart.
    assert set(to_dict(result)) == set(to_dict(flag(precise)))
    assert to_dict(result)["screen"] is True and to_dict(flag(precise))["screen"] is False
    assert to_dict(result)["confidence"] == "low"
    assert any("coarse call-graph screen" in w for w in to_dict(result)["warnings"])


def test_to_dict_screen_key_separates_a_screen_from_a_low_confidence_slice():
    # A fact-file verdict on a severity-2 source and a screen verdict both read "low"; the dict says which is which.
    slice_low = to_dict(flag({"authz_slice": [{"node": "h", "source_kind": "in_handle"}]}))
    screen_low = to_dict(flag({"authz_slice": [{"node": "RpcServerInqCallAttributesW", "source_kind": "client_pid"}],
                               "screen": True}))
    assert slice_low["confidence"] == "low" and screen_low["confidence"] == "low"
    assert slice_low["screen"] is False and screen_low["screen"] is True
    assert json.dumps(screen_low)


def test_local_client_pid_source_is_not_labelled_as_rpcserverinqcallattributes():
    # I_RpcBindingInqLocalClientPID maps to client_pid; the report must not name only RpcServerInqCallAttributes.
    calls = [("I_RpcBindingInqLocalClientPID", 0x2000)]
    result = flag(screen_facts("Svc::Op", 0x1000, calls))
    data = to_dict(result)
    assert data["wire_identity_source"]["kind"] == "client_pid"
    assert "I_RpcBindingInqLocalClientPID" in data["wire_identity_source"]["label"]
    assert "I_RpcBindingInqLocalClientPID" in data["wire_identity_source"]["detail"]
    assert "I_RpcBindingInqLocalClientPID" in plaintext(result)
    assert "(RPC client PID (RpcServerInqCallAttributes / I\\_RpcBindingInqLocalClientPID))" in markdown(result)


def test_screen_summary_makes_no_decision_level_claim():
    # Regression: a screen row only knows which APIs the function calls directly. On real files the screen
    # flags functions that merely verify a caller-passed PID, store it or trace it, so its summary must not
    # say the authorization decision trusts the identity or that no impersonation reaches the decision site.
    trusted = flag(screen_facts("f", 0x1000, [("RpcServerInqCallAttributesW", 0x1010)]))
    guarded = flag(screen_facts("f", 0x1000, [("RpcServerInqCallAttributesW", 0x1010),
                                              ("RpcImpersonateClient", 0x1020)]))
    none = flag(screen_facts("f", 0x1000, [("CloseHandle", 0x1010)]))
    assert trusted.verdict == WIRE_IDENTITY_TRUSTED and trusted.screen
    assert guarded.verdict == "impersonation-guarded" and none.verdict == NO_WIRE_IDENTITY
    for result in (trusted, guarded, none):
        summary = to_dict(result)["summary"]
        assert "call-graph screen" in summary
        assert "decision trusts" not in summary and "operand" not in summary
        assert summary in markdown(result) and summary in plaintext(result)
    assert "does not show that an authorization decision uses the value" in to_dict(trusted)["summary"]
    # The fact-file wording is unchanged, and the one-argument call still gives it.
    precise = to_dict(flag(FLAGGED))["summary"]
    assert precise == verdict_summary(WIRE_IDENTITY_TRUSTED)
    assert "trusts a wire-supplied identity" in precise
