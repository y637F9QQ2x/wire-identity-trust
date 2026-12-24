"""Windows IPC API-name classification, independent of Binary Ninja.

Maps a (possibly decorated) function name to its wire-identity source kind, or to
whether it impersonates the caller.  This is pure string logic with no Binary
Ninja dependency, so a headless caller (such as bn-orchestrator-mcp) can screen
a handler from a supplied call graph (a list of callee names) without a Binary
Ninja analysis.
The Binary Ninja adapter re-exports these so the in-view screen uses the same
tables as the headless path.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = ["impersonation_api", "normalize_api", "screen_facts", "wire_source_api"]

#: Client-impersonation APIs; the presence of one means the caller token is impersonated.
#: A tuple (not a set) keeps the core free of module-level mutable state.
_IMPERSONATION_APIS: Tuple[str, ...] = (
    "rpcimpersonateclient", "rpcimpersonateclient2", "rpcimpersonateclientcontainer",
    "coimpersonateclient", "impersonateclient", "impersonatenamedpipeclient",
    "impersonateloggedonuser", "impersonatesecuritycontext",
    # ALPC / LPC servers impersonate the port client through these ntdll exports (Nt and Zw forms).
    "ntalpcimpersonateclientofport", "zwalpcimpersonateclientofport",
    "ntalpcimpersonateclientcontainerofport", "zwalpcimpersonateclientcontainerofport",
    "ntimpersonateclientofport", "zwimpersonateclientofport",
)
#: Wire-identity-source APIs detectable from the call graph alone, each mapped to a core source kind.
#: A tuple of pairs (not a dict) keeps the core free of module-level mutable state.
#: rpcrt4.dll exports only the W and A forms (rpcasync.h maps the plain name to one of them with a
#: macro), so a real binary imports a suffixed name; both suffixed forms are listed explicitly.
_WIRE_SOURCE_APIS: Tuple[Tuple[str, str], ...] = (
    ("rpcserverinqcallattributes", "client_pid"),
    ("rpcserverinqcallattributesw", "client_pid"),
    ("rpcserverinqcallattributesa", "client_pid"),
    ("rpcserverinqcallattributesex", "client_pid"),
    # rpcrt4.dll export I_RpcBindingInqLocalClientPID: the ncalrpc caller PID without the call attributes.
    ("irpcbindinginqlocalclientpid", "client_pid"),
    ("getnamedpipeclientprocessid", "named_pipe_client_pid"),
)


def normalize_api(name: str) -> str:
    """Strip decoration so ``__imp_RpcImpersonateClient2@0`` and ``RpcImpersonateClient2`` match the same key."""
    text = str(name).strip().lower()
    for cut in ("::", "!"):
        if cut in text:
            text = text.rsplit(cut, 1)[-1]
    text = text.lstrip("_")
    for prefix in ("imp_", "impstub_", "stub_"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = text.split("@", 1)[0]
    return "".join(ch for ch in text if ch.isalnum())


def impersonation_api(name: str) -> bool:
    """True when ``name`` is a client-impersonation API."""
    return normalize_api(name) in _IMPERSONATION_APIS


def wire_source_api(name: str) -> Optional[str]:
    """The core source kind for a wire-source API ``name``, or ``None`` when it is not one."""
    key = normalize_api(name)
    for candidate, kind in _WIRE_SOURCE_APIS:
        if candidate == key:
            return kind
    return None


def screen_facts(handler: object, handler_addr: object, calls: Iterable[Tuple[str, object]]) -> Dict[str, Any]:
    """Build the coarse call-graph screen fact table for one handler from its callee names.

    ``calls`` yields ``(name, address)`` pairs.  Names are de-duplicated by their
    normalized form, so decorated spellings of one API count once.  A wire-source
    API becomes a slice node; a client-impersonation API becomes an impersonation
    site reported as on-path (a call graph cannot prove which path a call lies on,
    and on-path is the conservative choice: it suppresses the flag).  The decision
    site is the handler entry and the table carries ``"screen": True``, so
    :func:`~wire_identity_trust.core.verdict.flag` caps the confidence and says the
    result is a screen.  The in-view screen and any headless caller share this one
    builder, so both give the same verdict and confidence for the same calls.
    """
    name = handler.strip() if isinstance(handler, str) and handler.strip() else "handler"
    authz_slice: List[Dict[str, Any]] = []
    impersonation_sites: List[Dict[str, Any]] = []
    seen = set()
    for callee_name, addr in calls:
        key = normalize_api(callee_name)
        if not key or key in seen:
            continue
        seen.add(key)
        kind = wire_source_api(callee_name)
        if kind is not None:
            authz_slice.append({"node": callee_name, "source_kind": kind, "addr": addr})
        elif impersonation_api(callee_name):
            impersonation_sites.append({"api": callee_name, "addr": addr, "on_path": True})
    return {
        "handler": name,
        "handler_addr": handler_addr,
        "authz_decision_site": {"node": name, "addr": handler_addr},
        "authz_slice": authz_slice,
        "impersonation_sites": impersonation_sites,
        "screen": True,
    }
