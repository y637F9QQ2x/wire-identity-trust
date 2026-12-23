"""Classify a slice node's source kind as a wire-supplied identity, a locally verified one, or unknown.

A *wire-supplied identity* is a value that reaches the server from the caller:
an ``[in]`` PID / SID / string / handle parameter, the ``ClientPID`` reported by
``RpcServerInqCallAttributes``, a ``GetNamedPipeClientProcessId`` result, or a
field read out of the request buffer.  Trusting such a value in an authorization
decision, without impersonating the caller so the kernel verifies the identity,
is the confused-deputy pattern (CWE-807 / CWE-290 / CWE-441).

A *local* source is an identity the server computes about itself or obtains from
the kernel for the call (an impersonated caller token, the server's own PID or
SID, a compile-time constant).  Local sources are not caller-controlled.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, Tuple

from .errors import ParseError

__all__ = [
    "LOCAL", "UNKNOWN", "WIRE", "SourceKind", "canonical_kinds", "classify", "is_wire_identity",
    "local_kinds", "wire_kinds",
]

#: The three categories a source kind falls into.
WIRE = "wire"
LOCAL = "local"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class SourceKind:
    """One classified source: its canonical name, category, a label and a plain-English reason.

    ``severity`` ranks wire sources from 1 (weakest tell) to 5 (strongest);
    local and unknown sources have severity 0.
    """

    kind: str
    category: str
    severity: int = 0
    label: str = ""
    detail: str = ""

    @property
    def is_wire(self) -> bool:
        return self.category == WIRE


#: Canonical kinds: (name, category, severity, label, detail).  A module-level tuple of tuples,
#: not a dict, so the core keeps no mutable module-level state; the lookup maps are derived from it
#: once by the memoized ``_kind_table`` / ``_alias_table`` below.
_KINDS: Tuple[Tuple[str, str, int, str, str], ...] = (
    ("buffer_field", WIRE, 5, "request-buffer field",
     "A field read out of the request buffer is entirely caller-controlled and is not proof of identity."),
    ("in_sid", WIRE, 5, "[in] SID parameter",
     "A SID passed as an [in] parameter is caller-chosen and is not evidence that the caller owns that SID."),
    ("in_pid", WIRE, 4, "[in] process-id parameter",
     "A PID passed as an [in] parameter is caller-chosen; a PID is a weak, reusable identity signal that can "
     "point at an unrelated process after the original one exits."),
    ("named_pipe_client_pid", WIRE, 4, "GetNamedPipeClientProcessId result",
     "A named-pipe client PID can be forced by a crafted client and is a weak identity signal, not a verified "
     "caller identity."),
    ("client_pid", WIRE, 3, "RPC client PID (RpcServerInqCallAttributes / I_RpcBindingInqLocalClientPID)",
     "The RPC client PID (the RpcServerInqCallAttributes ClientPID or the I_RpcBindingInqLocalClientPID result) "
     "names the calling process but is influenced by the caller and must not drive an authorization decision "
     "without impersonation."),
    ("in_string", WIRE, 3, "[in] string parameter",
     "A caller-supplied name, path or account string used in the decision is wire-controlled."),
    ("in_handle", WIRE, 2, "[in] handle parameter",
     "A handle value passed by the caller is wire-controlled and may not refer to what the server assumes."),
    ("impersonation_token", LOCAL, 0, "impersonated caller token",
     "A token obtained after impersonating the caller reflects the kernel-verified caller identity."),
    ("server_identity", LOCAL, 0, "server-side identity",
     "An identity the server computes about itself (its own PID or SID) is not caller-controlled."),
    ("kernel_verified", LOCAL, 0, "kernel-verified identity",
     "An identity the kernel verified for this call is not wire-controlled."),
    ("constant", LOCAL, 0, "constant",
     "A compile-time constant is not caller-controlled."),
    ("local_var", LOCAL, 0, "local computation",
     "A value computed locally without caller input is not wire-controlled."),
)

#: Extra spellings mapped to a canonical kind (normalized on both sides before lookup).
_ALIASES: Tuple[Tuple[str, str], ...] = (
    ("pid", "in_pid"),
    ("processid", "in_pid"),
    ("inprocessid", "in_pid"),
    ("paramprocessid", "in_pid"),
    ("clientprocessidparam", "in_pid"),
    ("sid", "in_sid"),
    ("sidparam", "in_sid"),
    ("accountsid", "in_sid"),
    ("stringparam", "in_string"),
    ("name", "in_string"),
    ("path", "in_string"),
    ("account", "in_string"),
    ("accountname", "in_string"),
    ("handle", "in_handle"),
    ("handleparam", "in_handle"),
    ("rpcserverinqcallattributesclientpid", "client_pid"),
    ("inqcallattributesclientpid", "client_pid"),
    ("callattributesclientpid", "client_pid"),
    ("clientprocessid", "client_pid"),
    ("getnamedpipeclientprocessid", "named_pipe_client_pid"),
    ("pipeclientpid", "named_pipe_client_pid"),
    ("npclientpid", "named_pipe_client_pid"),
    ("requestbuffer", "buffer_field"),
    ("requestbufferfield", "buffer_field"),
    ("buffer", "buffer_field"),
    ("wirebuffer", "buffer_field"),
    ("ndrfield", "buffer_field"),
    ("impersonatedtoken", "impersonation_token"),
    ("clienttoken", "impersonation_token"),
    ("callertoken", "impersonation_token"),
    ("openthreadtoken", "impersonation_token"),
    ("threadtoken", "impersonation_token"),
    ("serverpid", "server_identity"),
    ("getcurrentprocessid", "server_identity"),
    ("ownsid", "server_identity"),
    ("serversid", "server_identity"),
    ("kernelidentity", "kernel_verified"),
    ("verifiedtoken", "kernel_verified"),
    ("const", "constant"),
    ("literal", "constant"),
    ("immediate", "constant"),
    ("local", "local_var"),
    ("localcomputation", "local_var"),
    ("computed", "local_var"),
)


def _norm(text: str) -> str:
    """Lower-case ``text`` and keep only its letters and digits, so spelling and punctuation do not matter."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


@lru_cache(maxsize=1)
def _kind_table() -> Dict[str, SourceKind]:
    """The canonical-name to :class:`SourceKind` map.

    Built once and memoized: ``classify`` is called once per slice node (up to the
    slice cap), so rebuilding this map and the alias map on every call wasted the
    bulk of the analysis time.  The map is read-only (``classify`` only looks up),
    so sharing the one instance is safe and keeps the result deterministic.
    """
    return {name: SourceKind(name, category, severity, label, detail)
            for name, category, severity, label, detail in _KINDS}


@lru_cache(maxsize=1)
def _alias_table() -> Dict[str, str]:
    """The normalized-spelling to canonical-name map, built once and memoized (read-only)."""
    table = {_norm(name): name for name, *_rest in _KINDS}
    for alias, canonical in _ALIASES:
        table[_norm(alias)] = canonical
    return table


def classify(raw_kind: object) -> SourceKind:
    """Classify a raw source-kind string.  Unrecognized strings return an :data:`UNKNOWN` kind.

    Raises :class:`ParseError` when ``raw_kind`` is not a string.
    """
    if not isinstance(raw_kind, str):
        raise ParseError(f"source kind must be a string, got {type(raw_kind).__name__}")
    canonical = _alias_table().get(_norm(raw_kind))
    if canonical is not None:
        return _kind_table()[canonical]
    return SourceKind(raw_kind.strip() or "unspecified", UNKNOWN, 0, raw_kind.strip() or "unspecified",
                      "The source kind is not recognized; it is treated as neither wire-supplied nor local.")


def is_wire_identity(raw_kind: object) -> bool:
    """True when ``raw_kind`` names a wire-supplied identity source."""
    try:
        return classify(raw_kind).is_wire
    except ParseError:
        return False


def canonical_kinds() -> Tuple[SourceKind, ...]:
    """Every recognized source kind, wire kinds first (strongest tell first), then local kinds."""
    table = _kind_table()
    ordered = sorted(table.values(), key=lambda k: (k.category != WIRE, -k.severity, k.kind))
    return tuple(ordered)


def wire_kinds() -> Tuple[SourceKind, ...]:
    return tuple(k for k in canonical_kinds() if k.category == WIRE)


def local_kinds() -> Tuple[SourceKind, ...]:
    return tuple(k for k in canonical_kinds() if k.category == LOCAL)
