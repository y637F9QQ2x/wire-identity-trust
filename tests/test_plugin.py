"""The command implementations and settings."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from wire_identity_trust import plugin
from wire_identity_trust.core.verdict import WIRE_IDENTITY_TRUSTED


def _view():
    return bn.BinaryView(b"\x00" * 256, start=0x1000)


def _write_facts(tmp_path, payload):
    path = tmp_path / "facts.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


FLAGGED = {
    "handler": "Svc::Op",
    "handler_addr": 0x1000,
    "authz_slice": [{"node": "pid", "source_kind": "in_pid", "addr": 0x1020}],
}


def test_flag_from_file_reports_and_annotates(tmp_path):
    bv = _view()
    bn.queue_response("get_open_filename_input", _write_facts(tmp_path, FLAGGED))
    result = plugin.flag_from_file(bv)
    assert result is not None and result.verdict == WIRE_IDENTITY_TRUSTED
    assert bn.REPORTS and "Svc::Op" in bn.REPORTS[-1][2]
    assert plugin.adapter.COMMENT_PREFIX in bv.get_comment_at(0x1000)  # annotated by default


def test_flag_from_file_without_a_file_returns_none():
    # The file-open dialog returned nothing (user dismissed it); nothing to analyze.
    bv = _view()
    bn.queue_response("get_open_filename_input", None)
    assert plugin.flag_from_file(bv) is None


def test_flag_from_file_cancelled_task_returns_none_and_presents_nothing(tmp_path, monkeypatch):
    # Regression (finding 7): a cancelled analysis yields no verdict and no report.
    from wire_identity_trust.core.errors import AnalysisCancelled

    def cancelled(_data, **_kwargs):
        raise AnalysisCancelled("cancelled")

    monkeypatch.setattr(plugin, "flag", cancelled)
    bv = _view()
    before = len(bn.REPORTS)
    bn.queue_response("get_open_filename_input", _write_facts(tmp_path, FLAGGED))
    assert plugin.flag_from_file(bv) is None
    assert len(bn.REPORTS) == before  # nothing presented


def test_flag_from_file_runs_in_a_cancellable_background_task():
    # The command uses a BackgroundTaskThread with cancellation enabled.
    bv = _view()
    task = plugin._FlagTask(bv, FLAGGED, screen=False)
    assert task.can_cancel is True
    task.start()
    assert task.result is not None and task.result.verdict == WIRE_IDENTITY_TRUSTED


def test_flag_from_file_bad_file_reports_error(tmp_path):
    bv = _view()
    path = tmp_path / "bad.json"
    path.write_text("{nope", encoding="utf-8")
    bn.queue_response("get_open_filename_input", str(path))
    assert plugin.flag_from_file(bv) is None
    assert any("Could not flag" in t for lvl, t, _g in bn.LOG if lvl == "error")


def _deferred_start(monkeypatch):
    """Model the real API: ``start()`` returns at once and ``run()`` happens later, on a worker thread."""
    pending = []

    def start(self):
        pending.append(self)

    monkeypatch.setattr(plugin._FlagTask, "start", start)
    return pending


def test_parse_error_is_reported_from_the_task_when_it_runs_asynchronously(tmp_path, monkeypatch):
    # Regression (B-B1): on the real API run() finishes after the command returned, so the
    # ParseError must be reported from run() itself, not read back from task.error after start().
    pending = _deferred_start(monkeypatch)
    bv = _view()
    bn.STATE["ui"] = True
    bn.queue_response("get_open_filename_input", _write_facts(tmp_path, {"authz_slice": "not a list"}))
    assert plugin.flag_from_file(bv) is None
    assert not any(lvl == "error" for lvl, _t, _g in bn.LOG)  # nothing ran yet
    assert len(pending) == 1
    pending[0].run()  # the worker thread runs later
    errors = [t for lvl, t, _g in bn.LOG if lvl == "error"]
    assert errors and "Could not flag the fact file" in errors[-1] and "authz_slice" in errors[-1]
    assert bn.MESSAGES and "Could not flag the fact file" in bn.MESSAGES[-1][1]


def test_screen_parse_error_uses_the_screen_wording(monkeypatch):
    pending = _deferred_start(monkeypatch)
    bv = _view()
    plugin._run_flag(bv, {"authz_slice": [1]}, screen=True, what="Could not screen the function")
    pending[0].run()
    assert any(lvl == "error" and "Could not screen the function" in t for lvl, t, _g in bn.LOG)


def test_unexpected_failure_in_the_task_is_logged_and_shown(tmp_path, monkeypatch):
    # Regression (B-B3): an exception on the worker thread escapes the command's _safe wrapper,
    # so run() itself must log it at error level and show a message instead of failing silently.
    def boom(*_args, **_kwargs):
        raise RuntimeError("report rendering exploded")

    monkeypatch.setattr(plugin, "_present", boom)
    bv = _view()
    bn.STATE["ui"] = True
    task = plugin._FlagTask(bv, FLAGGED, screen=False, what="Could not flag the fact file")
    task.run()  # must not raise
    errors = [t for lvl, t, _g in bn.LOG if lvl == "error"]
    assert errors and "report rendering exploded" in errors[-1] and "Traceback" in errors[-1]
    assert bn.MESSAGES and "report rendering exploded" in bn.MESSAGES[-1][1]


def test_screen_function_flags_wire_source():
    bv = _view()
    handler = bv.add_fake_function(0x1000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x1000, "Svc::Op"))
    callee = bv.add_fake_function(0x2000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x2000, "RpcServerInqCallAttributes"))
    handler.callees = [callee]
    result = plugin.screen_function(bv, handler)
    assert result is not None and result.verdict == WIRE_IDENTITY_TRUSTED
    assert bn.REPORTS


def test_screen_function_no_wire_source_notes_and_reports():
    bv = _view()
    handler = bv.add_fake_function(0x1000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x1000, "Svc::Op"))
    result = plugin.screen_function(bv, handler)
    assert result is not None and result.verdict == "no-wire-identity"
    assert any("no wire-source API" in t for _lvl, t, _g in bn.LOG)


def test_screen_function_requires_view_and_function():
    with pytest.raises(ValueError):
        plugin.screen_function(None, None)


def test_show_reference_renders():
    bv = _view()
    plugin.show_reference(bv)
    assert bn.REPORTS and "source kinds" in bn.REPORTS[-1][1]


def test_setting_defaults_without_registration():
    assert plugin._setting("annotateHandler") is True
    assert plugin._setting("onlyAnnotateFlagged") is False


def test_only_annotate_flagged_suppresses_unflagged(tmp_path):
    bv = _view()
    plugin._register_settings()
    bn.Settings().set_bool("wire_identity_trust.onlyAnnotateFlagged", True)
    bn.queue_response("get_open_filename_input",
                      _write_facts(tmp_path, {"handler": "Svc::Safe", "handler_addr": 0x1000,
                                              "authz_slice": [{"node": "t", "source_kind": "impersonation_token"}]}))
    result = plugin.flag_from_file(bv)
    assert result.verdict == "no-wire-identity"
    assert plugin.adapter.COMMENT_PREFIX not in (bv.get_comment_at(0x1000) or "")


def test_annotate_handler_can_be_disabled(tmp_path):
    bv = _view()
    plugin._register_settings()
    bn.Settings().set_bool("wire_identity_trust.annotateHandler", False)
    bn.queue_response("get_open_filename_input", _write_facts(tmp_path, FLAGGED))
    plugin.flag_from_file(bv)
    assert plugin.adapter.COMMENT_PREFIX not in (bv.get_comment_at(0x1000) or "")


def test_fact_result_json_is_tool_shaped():
    payload = json.loads(plugin.fact_result_json(FLAGGED))
    assert payload["verdict"] == WIRE_IDENTITY_TRUSTED
    assert set(["wire_identity_source", "authz_decision_site", "impersonation_present", "verdict"]) <= set(payload)


def test_register_is_idempotent(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)
    plugin.register()
    count = len(bn.PluginCommand.registered)
    plugin.register()
    assert len(bn.PluginCommand.registered) == count == len(plugin.COMMANDS)
    assert bn.Settings().contains("wire_identity_trust.annotateHandler")


def test_settings_registration_failure_is_tolerated(monkeypatch):
    monkeypatch.setattr(plugin, "_REGISTERED", False)

    def boom():
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(plugin, "_register_settings", boom)
    plugin.register()  # must not raise
    assert len(bn.PluginCommand.registered) == len(plugin.COMMANDS)


def test_screen_function_marks_the_report_and_comment_as_a_screen():
    # ULTRACODE-B screen-overclaims-confidence: a screen verdict is capped and labelled.
    bv = _view()
    handler = bv.add_fake_function(0x1000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x1000, "Svc::Op"))
    callee = bv.add_fake_function(0x2000)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, 0x2000, "GetNamedPipeClientProcessId"))
    handler.callees = [callee]
    result = plugin.screen_function(bv, handler)
    assert result is not None and result.verdict == WIRE_IDENTITY_TRUSTED
    assert result.screen is True and result.confidence == "low"
    assert "coarse call-graph screen" in bn.REPORTS[-1][2]
    comment = bv.get_comment_at(0x1000)
    assert comment.startswith(f"{plugin.adapter.COMMENT_PREFIX} screen: {WIRE_IDENTITY_TRUSTED}")
    # A later path-precise verdict replaces the screen comment (same prefix), leaving one plugin line.
    plugin._present(bv, plugin.flag(FLAGGED))
    comment = bv.get_comment_at(0x1000)
    assert comment.count(plugin.adapter.COMMENT_PREFIX) == 1 and "screen:" not in comment


def test_flag_from_file_comment_has_no_screen_marker(tmp_path):
    bv = _view()
    bn.queue_response("get_open_filename_input", _write_facts(tmp_path, FLAGGED))
    result = plugin.flag_from_file(bv)
    assert result is not None and result.screen is False
    assert "screen:" not in bv.get_comment_at(0x1000)
