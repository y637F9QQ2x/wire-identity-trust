"""Binary Ninja glue: load fact tables, run a best-effort in-view screen, and show or annotate results.

The precise verdict comes from a backward slice produced by any data-flow tool
(for example Mole or Tanto, or your own MLIL-SSA slice) and fed in as JSON
(``Flag From Fact File``).  The in-view
screen (``Screen Function``) is a coarse pre-filter: it classifies the API calls
a handler makes.  Neither path parses raw bytes; the core consumes structured
facts only.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional, Tuple

import binaryninja as bn

from .core.apis import impersonation_api, normalize_api, wire_source_api
from .core.errors import ParseError

__all__ = [
    "COMMENT_PREFIX", "LOGGER_NAME", "MAX_FACT_FILE_BYTES", "collect_from_function", "impersonation_api",
    "load_fact_file", "log", "normalize_api", "set_handler_comment", "show_message", "show_report", "ui_enabled",
    "wire_source_api",
]

LOGGER_NAME = "Wire-Identity Trust Flagger"
COMMENT_PREFIX = "[wire-identity-trust]"
#: Hard cap on the size of a fact file read from disk (a slice JSON is small; a huge file is a mistake).
MAX_FACT_FILE_BYTES = 64 * 1024 * 1024


def log(level: str, message: str) -> None:
    writer = {"debug": bn.log_debug, "info": bn.log_info, "warn": bn.log_warn, "error": bn.log_error}[level]
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(bn, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if not ui_enabled():
        return
    icon = bn.MessageBoxIcon.ErrorIcon if error else (
        bn.MessageBoxIcon.WarningIcon if warning else bn.MessageBoxIcon.InformationIcon)
    bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    target = bv if (bv is not None and hasattr(bv, "show_markdown_report")) else bn
    target.show_markdown_report(title, markdown, plaintext)


def load_fact_file(path: str) -> Dict[str, Any]:
    """Read a handler fact table (the slice JSON) from ``path``.  Raises :class:`ParseError` on any problem.

    Deeply nested JSON makes ``json.loads`` raise ``RecursionError`` (a
    ``RuntimeError`` subclass, not a ``ValueError``), so that is caught here too:
    this parser only ever raises :class:`ParseError`, never ``RecursionError``.
    """
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FACT_FILE_BYTES + 1)
    except OSError as exc:
        raise ParseError(f"could not read {path}: {exc}") from None
    if len(raw) > MAX_FACT_FILE_BYTES:
        raise ParseError(f"{path} is larger than {MAX_FACT_FILE_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ParseError(f"{path} is not valid UTF-8 JSON: {exc}") from None
    if not isinstance(data, dict):
        raise ParseError(f"{path} must contain a JSON object")
    return data


def _name_at(bv: Any, addr: int) -> str:
    """The name of what lives at a callee address: its symbol, else its function.  Never raises.

    The symbol comes first because an imported API (an IAT slot or an import thunk)
    has an ImportAddressSymbol / ImportedFunctionSymbol but usually no Function.
    """
    try:
        symbol = bv.get_symbol_at(addr) if bv is not None else None
        name = str(getattr(symbol, "name", "") or "") if symbol is not None else ""
        if name:
            return name
    except Exception:
        pass
    try:
        func = bv.get_function_at(addr) if bv is not None else None
        return str(getattr(func, "name", "") or "") if func is not None else ""
    except Exception:
        return ""


def _callee_names(bv: Any, func: Any) -> List[Tuple[str, Optional[int]]]:
    """Distinct ``(name, address)`` of what ``func`` calls, imports included; best-effort and never raising.

    ``Function.callees`` leaves out imported functions (they have no Function
    object), so the names are resolved from ``Function.callee_addresses`` through the
    view's symbols.  ``callees`` is only the fallback when the addresses are unavailable.
    """
    found: List[Tuple[str, Optional[int]]] = []
    seen = set()
    pairs: List[Tuple[str, Optional[int]]] = []
    try:
        addresses = list(func.callee_addresses)
    except Exception:
        addresses = None
    if addresses is not None:
        if bv is None:
            bv = getattr(func, "view", None)
        for addr in addresses:
            if isinstance(addr, int):
                pairs.append((_name_at(bv, addr), addr))
    else:
        try:
            callees = list(getattr(func, "callees", None) or [])
        except Exception:
            callees = []
        for callee in callees:
            try:
                name = str(getattr(callee, "name", "") or "")
                addr = getattr(callee, "start", None)
            except Exception:
                continue
            pairs.append((name, addr if isinstance(addr, int) else None))
    for name, addr in pairs:
        if not name or name in seen:
            continue
        seen.add(name)
        found.append((name, addr))
    return found


def collect_from_function(bv: Any, func: Any) -> Dict[str, Any]:
    """Build a best-effort fact table for ``func`` from the APIs it calls (a coarse screen).

    The call graph reveals the wire-source APIs (RpcServerInqCallAttributes
    ClientPID, I_RpcBindingInqLocalClientPID, GetNamedPipeClientProcessId) and the
    client-impersonation APIs (RPC, COM, named-pipe and ALPC forms).
    An in-view screen cannot prove which path an impersonation call lies on, so a
    present impersonation call is reported as on-path (conservative: it suppresses
    the flag).  Feed a real backward slice through the fact-file command for a
    path-precise verdict.
    """
    name = ""
    start = None
    try:
        name = str(getattr(func, "name", "") or "")
        start = getattr(func, "start", None)
    except Exception:
        pass
    authz_slice: List[Dict[str, Any]] = []
    impersonation_sites: List[Dict[str, Any]] = []
    for callee_name, addr in _callee_names(bv, func):
        kind = wire_source_api(callee_name)
        if kind is not None:
            authz_slice.append({"node": callee_name, "source_kind": kind, "addr": addr})
        elif impersonation_api(callee_name):
            impersonation_sites.append({"api": callee_name, "addr": addr, "on_path": True})
    return {
        "handler": name or "handler",
        "handler_addr": start if isinstance(start, int) else None,
        "authz_decision_site": {"node": name or "handler", "addr": start if isinstance(start, int) else None},
        "authz_slice": authz_slice,
        "impersonation_sites": impersonation_sites,
        "screen": True,
    }


def set_handler_comment(bv: Any, addr: Optional[int], text: str) -> bool:
    """Write ``COMMENT_PREFIX text`` at ``addr`` (one undo step).  Returns whether a comment was written."""
    if bv is None or not isinstance(addr, int):
        return False
    line = f"{COMMENT_PREFIX} {text}"
    begin = getattr(bv, "begin_undo_actions", None)
    identifier = None
    if callable(begin):
        try:
            identifier = begin()
        except Exception:
            identifier = None
    try:
        existing = bv.get_comment_at(addr)
        if COMMENT_PREFIX in (existing or ""):
            kept = "\n".join(ln for ln in (existing or "").split("\n") if COMMENT_PREFIX not in ln)
            existing = kept
        merged = f"{existing}\n{line}".strip() if existing else line
        bv.set_comment_at(addr, merged)
    finally:
        commit = getattr(bv, "commit_undo_actions", None)
        if callable(commit) and identifier is not None:
            try:
                commit(identifier)
            except Exception:
                pass
    return True
