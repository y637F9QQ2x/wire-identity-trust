"""Windows IPC API-name classification, independent of Binary Ninja.

Maps a (possibly decorated) function name to its wire-identity source kind, or to
whether it impersonates the caller.  This is pure string logic with no Binary
Ninja dependency, so the headless orchestrator can screen a handler from a
supplied call graph (a list of callee names) without a Binary Ninja analysis.
The Binary Ninja adapter re-exports these so the in-view screen uses the same
tables as the headless path.
"""

from __future__ import annotations

from typing import Optional, Tuple

__all__ = ["impersonation_api", "normalize_api", "wire_source_api"]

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
