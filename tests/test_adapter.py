"""The Binary Ninja glue layer."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from wire_identity_trust import bn_adapter as adapter
from wire_identity_trust.core.errors import ParseError


def _view():
    return bn.BinaryView(b"\x00" * 256, start=0x1000)


def _func_named(bv, start, name):
    func = bv.add_fake_function(start)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, start, name))
    return func


# --------------------------------------------------------------------------- API classification


@pytest.mark.parametrize("name", ["RpcImpersonateClient", "RpcImpersonateClient2", "__imp_CoImpersonateClient",
                                  "_RpcImpersonateClientContainer", "KERNELBASE!ImpersonateNamedPipeClient",
                                  "IServerSecurity::ImpersonateClient"])
def test_impersonation_apis_recognized(name):
    assert adapter.impersonation_api(name)


def test_non_impersonation_api():
    assert not adapter.impersonation_api("memcpy")
    assert not adapter.impersonation_api("RpcServerInqCallAttributes")


@pytest.mark.parametrize("name, kind", [
    ("RpcServerInqCallAttributes", "client_pid"),
    ("RpcServerInqCallAttributesEx", "client_pid"),
    ("GetNamedPipeClientProcessId", "named_pipe_client_pid"),
    ("__imp_GetNamedPipeClientProcessId", "named_pipe_client_pid"),
])
def test_wire_source_apis(name, kind):
    assert adapter.wire_source_api(name) == kind


def test_wire_source_api_none_for_other():
    assert adapter.wire_source_api("OpenProcess") is None


# --------------------------------------------------------------------------- fact files


def test_load_fact_file_roundtrip(tmp_path):
    path = tmp_path / "facts.json"
    payload = {"authz_slice": [{"node": "pid", "source_kind": "in_pid"}]}
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert adapter.load_fact_file(str(path)) == payload


def test_load_fact_file_missing(tmp_path):
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(tmp_path / "nope.json"))


def test_load_fact_file_bad_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(path))


def test_load_fact_file_not_an_object(tmp_path):
    path = tmp_path / "arr.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(path))


def test_load_fact_file_deeply_nested_json_raises_parse_error_not_recursion(tmp_path):
    # Regression (finding 2): json.loads raises RecursionError (a RuntimeError), which must be caught.
    path = tmp_path / "deep.json"
    path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(path))


def test_load_fact_file_deeply_nested_objects_raise_parse_error(tmp_path):
    path = tmp_path / "deepobj.json"
    path.write_text('{"a":' * 40000 + "1" + "}" * 40000, encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(path))


def test_load_fact_file_too_big(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_FACT_FILE_BYTES", 8)
    path = tmp_path / "big.json"
    path.write_text(json.dumps({"authz_slice": []}), encoding="utf-8")
    with pytest.raises(ParseError):
        adapter.load_fact_file(str(path))


# --------------------------------------------------------------------------- function screen


def test_collect_from_function_flags_wire_source_without_impersonation():
    bv = _view()
    handler = _func_named(bv, 0x1000, "ExampleSvc::Query")
    handler.callees = [
        _func_named(bv, 0x2000, "RpcServerInqCallAttributes"),
        _func_named(bv, 0x2100, "memcpy"),
    ]
    data = adapter.collect_from_function(bv, handler)
    assert data["handler"] == "ExampleSvc::Query" and data["handler_addr"] == 0x1000
    assert data["screen"] is True
    assert len(data["authz_slice"]) == 1 and data["authz_slice"][0]["source_kind"] == "client_pid"
    assert data["impersonation_sites"] == []


def test_collect_from_function_records_impersonation_on_path():
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    handler.callees = [
        _func_named(bv, 0x2000, "GetNamedPipeClientProcessId"),
        _func_named(bv, 0x2100, "RpcImpersonateClient"),
    ]
    data = adapter.collect_from_function(bv, handler)
    assert len(data["authz_slice"]) == 1
    assert len(data["impersonation_sites"]) == 1 and data["impersonation_sites"][0]["on_path"] is True


def test_collect_from_function_deduplicates_callees():
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    dup = _func_named(bv, 0x2000, "RpcServerInqCallAttributes")
    handler.callees = [dup, dup]
    data = adapter.collect_from_function(bv, handler)
    assert len(data["authz_slice"]) == 1


def test_collect_from_function_finds_imported_apis_with_no_function_object():
    # Regression (B-B2): the real Function.callees leaves out imports, which have only a symbol (IAT slot).
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportAddressSymbol, 0x3000, "__imp_RpcServerInqCallAttributesW"))
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.ImportedFunctionSymbol, 0x3008, "RpcImpersonateClient"))
    handler.callee_addresses = [0x3000, 0x3008]
    assert handler.callees == []  # as on the real API: no Function object for an import
    data = adapter.collect_from_function(bv, handler)
    assert [n["source_kind"] for n in data["authz_slice"]] == ["client_pid"]
    assert data["authz_slice"][0]["addr"] == 0x3000
    assert [s["api"] for s in data["impersonation_sites"]] == ["RpcImpersonateClient"]


def test_collect_from_function_names_an_unsymbolled_local_callee_from_its_function():
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    bv.add_fake_function(0x2000)  # no user symbol: the function's own (auto) name is used
    handler.callee_addresses = [0x2000, 0x9999]  # 0x9999: nothing there, skipped
    data = adapter.collect_from_function(bv, handler)
    assert data["authz_slice"] == [] and data["impersonation_sites"] == []


def test_collect_from_function_never_raises_on_a_broken_view():
    class Broken:
        def get_symbol_at(self, addr):
            raise RuntimeError("boom")

        def get_function_at(self, addr):
            raise RuntimeError("boom")

    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    handler.callee_addresses = [0x2000]
    data = adapter.collect_from_function(Broken(), handler)
    assert data["authz_slice"] == []


def test_collect_from_function_falls_back_to_callees_without_addresses():
    class Callee:
        name = "GetNamedPipeClientProcessId"
        start = 0x2000

    class OldFunc:
        name = "Svc::Op"
        start = 0x1000
        callees = [Callee()]

        @property
        def callee_addresses(self):
            raise AttributeError("not available")

    data = adapter.collect_from_function(_view(), OldFunc())
    assert [n["source_kind"] for n in data["authz_slice"]] == ["named_pipe_client_pid"]


def test_collect_from_function_tolerates_no_callees():
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    data = adapter.collect_from_function(bv, handler)
    assert data["authz_slice"] == [] and data["impersonation_sites"] == []


# --------------------------------------------------------------------------- comments / UI


def test_set_handler_comment_writes_and_dedups():
    bv = _view()
    assert adapter.set_handler_comment(bv, 0x1000, "wire-identity-trusted") is True
    assert adapter.COMMENT_PREFIX in bv.get_comment_at(0x1000)
    # a second write replaces the plugin line, keeping only one
    adapter.set_handler_comment(bv, 0x1000, "no-wire-identity")
    comment = bv.get_comment_at(0x1000)
    assert comment.count(adapter.COMMENT_PREFIX) == 1 and "no-wire-identity" in comment


def test_set_handler_comment_preserves_other_lines():
    bv = _view()
    bv.set_comment_at(0x1000, "user note")
    adapter.set_handler_comment(bv, 0x1000, "wire-identity-trusted")
    comment = bv.get_comment_at(0x1000)
    assert "user note" in comment and adapter.COMMENT_PREFIX in comment


def test_set_handler_comment_needs_view_and_addr():
    bv = _view()
    assert adapter.set_handler_comment(None, 0x1000, "x") is False
    assert adapter.set_handler_comment(bv, None, "x") is False


def test_show_message_is_silent_without_ui():
    adapter.show_message("T", "body")
    assert bn.MESSAGES == []


def test_show_message_with_ui():
    bn.STATE["ui"] = True
    adapter.show_message("T", "body", error=True)
    assert bn.MESSAGES and bn.MESSAGES[-1][0] == "T"


def test_show_report_targets_the_view():
    bv = _view()
    adapter.show_report(bv, "Title", "# md", "text")
    assert bn.REPORTS and bn.REPORTS[-1][1] == "Title"


def test_log_levels():
    adapter.log("warn", "careful")
    assert ("warn", "careful", adapter.LOGGER_NAME) in bn.LOG


def test_collect_from_function_sees_local_client_pid_and_alpc_impersonation():
    # The local client PID API and the ALPC impersonation APIs, through the in-view screen.
    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    handler.callees = [
        _func_named(bv, 0x2000, "I_RpcBindingInqLocalClientPID"),
        _func_named(bv, 0x2100, "NtAlpcImpersonateClientOfPort"),
    ]
    data = adapter.collect_from_function(bv, handler)
    assert [n["source_kind"] for n in data["authz_slice"]] == ["client_pid"]
    assert [s["api"] for s in data["impersonation_sites"]] == ["NtAlpcImpersonateClientOfPort"]



def test_collect_from_function_uses_the_shared_core_screen_builder():
    # The in-view screen and a headless caller build the same fact table, so they give the same confidence.
    from wire_identity_trust.core.apis import screen_facts

    bv = _view()
    handler = _func_named(bv, 0x1000, "Svc::Op")
    handler.callees = [
        _func_named(bv, 0x2000, "GetNamedPipeClientProcessId"),
        _func_named(bv, 0x2100, "RpcImpersonateClient"),
    ]
    data = adapter.collect_from_function(bv, handler)
    expected = screen_facts("Svc::Op", 0x1000, [("GetNamedPipeClientProcessId", 0x2000),
                                                ("RpcImpersonateClient", 0x2100)])
    assert data == expected and data["screen"] is True
