"""Windows IPC API-name classification (the headless-screen primitive).

These live in the core so the orchestrator can screen a handler from a supplied
call graph with no Binary Ninja present; ``test_engineering_rules`` proves the
module imports only the standard library.
"""

from __future__ import annotations

import pytest

from wire_identity_trust.core.apis import impersonation_api, normalize_api, screen_facts, wire_source_api


@pytest.mark.parametrize("name", [
    "RpcImpersonateClient", "RpcImpersonateClient2", "RpcImpersonateClientContainer",
    "CoImpersonateClient", "ImpersonateNamedPipeClient", "ImpersonateLoggedOnUser",
    "__imp_CoImpersonateClient", "_RpcImpersonateClientContainer",
    "KERNELBASE!ImpersonateNamedPipeClient", "IServerSecurity::ImpersonateClient",
    "__impstub_RpcImpersonateClient2@0",
])
def test_impersonation_apis_recognized(name):
    assert impersonation_api(name) is True


@pytest.mark.parametrize("name", ["memcpy", "RpcServerInqCallAttributes", "OpenProcess", ""])
def test_non_impersonation_apis(name):
    assert impersonation_api(name) is False


@pytest.mark.parametrize("name, kind", [
    ("RpcServerInqCallAttributes", "client_pid"),
    ("RpcServerInqCallAttributesEx", "client_pid"),
    ("GetNamedPipeClientProcessId", "named_pipe_client_pid"),
    ("__imp_GetNamedPipeClientProcessId", "named_pipe_client_pid"),
    ("ADVAPI32!RpcServerInqCallAttributes@8", "client_pid"),
])
def test_wire_source_apis(name, kind):
    assert wire_source_api(name) == kind


@pytest.mark.parametrize("name", [
    "RpcServerInqCallAttributesW", "RpcServerInqCallAttributesA", "__imp_RpcServerInqCallAttributesW",
    "__imp_RpcServerInqCallAttributesA", "RPCRT4!RpcServerInqCallAttributesW", "RpcServerInqCallAttributesW@8",
])
def test_wire_source_api_matches_the_real_suffixed_exports(name):
    # Regression (A-A1): rpcrt4.dll exports only the W/A forms, so a real binary imports a suffixed name.
    assert wire_source_api(name) == "client_pid"


@pytest.mark.parametrize("name", ["OpenProcess", "memcpy", "RpcImpersonateClient", ""])
def test_wire_source_api_none_for_others(name):
    assert wire_source_api(name) is None


def test_normalize_strips_decoration():
    assert normalize_api("__imp_RpcImpersonateClient2@0") == "rpcimpersonateclient2"
    assert normalize_api("NS::Fn") == "fn"
    assert normalize_api("mod!Fn@12") == "fn"
    assert normalize_api("  Plain_Name  ") == "plainname"


def test_classification_needs_no_binary_ninja():
    # Regression (finding 8): the screen classifier is pure stdlib logic, usable headless.
    import sys

    assert "binaryninja" not in sys.modules.get("wire_identity_trust.core.apis").__dict__
    assert wire_source_api("RpcServerInqCallAttributes") == "client_pid"
    assert impersonation_api("RpcImpersonateClient") is True


@pytest.mark.parametrize("name", [
    "I_RpcBindingInqLocalClientPID", "__imp_I_RpcBindingInqLocalClientPID", "RPCRT4!I_RpcBindingInqLocalClientPID",
    "I_RpcBindingInqLocalClientPID@8",
])
def test_local_client_pid_api_is_a_wire_source(name):
    # rpcrt4's I_RpcBindingInqLocalClientPID yields the ncalrpc caller PID.
    assert normalize_api(name) == "irpcbindinginqlocalclientpid"
    assert wire_source_api(name) == "client_pid"
    assert impersonation_api(name) is False


@pytest.mark.parametrize("name", [
    "NtAlpcImpersonateClientOfPort", "ZwAlpcImpersonateClientOfPort",
    "NtAlpcImpersonateClientContainerOfPort", "ZwAlpcImpersonateClientContainerOfPort",
    "NtImpersonateClientOfPort", "ZwImpersonateClientOfPort",
    "__imp_NtAlpcImpersonateClientOfPort", "ntdll!NtImpersonateClientOfPort",
])
def test_alpc_impersonation_apis_recognized(name):
    # An ALPC/LPC server impersonating its port client is guarded.
    assert impersonation_api(name) is True
    assert wire_source_api(name) is None



def test_screen_facts_marks_a_screen_and_dedups_decorated_names():
    calls = [("RpcServerInqCallAttributesW", 0x2000), ("__imp_RpcServerInqCallAttributesW", 0x2008),
             ("RpcImpersonateClient", 0x2100), ("", 0x2200), ("memcpy", 0x2300)]
    facts = screen_facts("  Svc::Op ", 0x1000, calls)
    assert facts["screen"] is True
    assert facts["handler"] == "Svc::Op" and facts["handler_addr"] == 0x1000
    assert facts["authz_decision_site"] == {"node": "Svc::Op", "addr": 0x1000}
    assert facts["authz_slice"] == [{"node": "RpcServerInqCallAttributesW", "source_kind": "client_pid",
                                     "addr": 0x2000}]
    assert facts["impersonation_sites"] == [{"api": "RpcImpersonateClient", "addr": 0x2100, "on_path": True}]
    assert screen_facts(None, None, [])["handler"] == "handler"


def test_screen_facts_feed_flag_as_a_capped_screen():
    from wire_identity_trust.core.verdict import WIRE_IDENTITY_TRUSTED, flag

    result = flag(screen_facts("f", 0x1000, [("GetNamedPipeClientProcessId", 0x2000)]))
    assert result.verdict == WIRE_IDENTITY_TRUSTED and result.screen is True and result.confidence == "low"
