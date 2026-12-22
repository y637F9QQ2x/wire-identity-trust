"""Plugin registration (commands, settings) and the command implementations.

Three commands: flag a handler from a supplied fact file (the precise path, fed
by a backward slice from any data-flow tool, for example Mole or Tanto, or your
own MLIL-SSA slice), screen the current function from its
call graph (a coarse pre-filter), and show the recognized source-kind reference.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, Dict, Optional, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.errors import AnalysisCancelled, ParseError
from .core.report import markdown, plaintext, source_reference, to_dict
from .core.verdict import INDETERMINATE_TRUNCATED, WIRE_IDENTITY_TRUSTED, Verdict, flag

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "flag_from_file", "register",
           "screen_function", "show_reference"]

MENU = "Wire-Identity Trust Flagger"
SETTINGS_GROUP = "wire_identity_trust"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("annotateHandler", {
        "title": "Annotate the handler",
        "type": "boolean",
        "default": True,
        "description": "Write the verdict as a comment at the handler address.",
    }),
    ("onlyAnnotateFlagged", {
        "title": "Annotate only flagged handlers",
        "type": "boolean",
        "default": False,
        "description": ("Write a comment only when the verdict is wire-identity-trusted; off also annotates "
                        "every other verdict."),
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, MENU)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _setting(name: str, bv: Any = None) -> bool:
    settings = bn.Settings()
    try:
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name), bv))
    except Exception:
        return bool(_DEFAULTS[name])


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    adapter.show_message(MENU, text, error=level == "error", warning=level == "warn")


def _annotate(bv: Any, result: Verdict) -> None:
    if not _setting("annotateHandler", bv):
        return
    if _setting("onlyAnnotateFlagged", bv) and result.verdict != WIRE_IDENTITY_TRUSTED:
        return
    # A screen verdict is marked "screen:" after the prefix so it never reads like a path-precise one; the
    # comment still starts with COMMENT_PREFIX, so set_handler_comment replaces old and new comments alike.
    note = f"screen: {result.verdict}" if result.screen else result.verdict
    if result.wire_source is not None:
        note += f"; source {result.wire_source.source.kind}"
    note += f"; impersonation on path: {'yes' if result.impersonation_present else 'no'}"
    adapter.set_handler_comment(bv, result.handler_addr, note)


def _present(bv: Any, result: Verdict) -> Verdict:
    title = f"{MENU}: {result.handler}"
    adapter.show_report(bv, title, markdown(result), plaintext(result))
    level = "warn" if result.verdict in (WIRE_IDENTITY_TRUSTED, INDETERMINATE_TRUNCATED) else "info"
    adapter.log(level, f"{result.handler}: {result.verdict} ({result.confidence} confidence)")
    _annotate(bv, result)
    return result


class _FlagTask(bn.BackgroundTaskThread):
    """Run the verdict computation off the UI thread so a runaway slice can be cancelled.

    The work is pure CPU over the supplied facts; it is cancellable (the task's
    ``cancelled`` flag drives the core ``should_cancel`` poll), and the result is
    presented when it finishes.  A malformed fact is reported, not raised to the UI.

    On the real API ``start()`` returns at once and ``run()`` executes on a worker
    thread after the command has returned, so every outcome (a parse error, or any
    unexpected failure) is reported from inside ``run()`` itself.
    """

    def __init__(self, bv: Any, data: Dict[str, Any], screen: bool, what: str = "Could not flag") -> None:
        bn.BackgroundTaskThread.__init__(self, f"{MENU}: analyzing...", True)
        self._bv = bv
        self._data = data
        self._screen = screen
        self._what = what
        self.result: Optional[Verdict] = None
        self.error: Optional[ParseError] = None

    def _is_cancelled(self) -> bool:
        try:
            return bool(self.cancelled)
        except Exception:
            return False

    def run(self) -> None:
        try:
            self._run()
        except Exception as exc:  # the worker thread has no caller to catch this: report it here
            adapter.log("error", f"{MENU}: analysis failed: {exc}\n{traceback.format_exc()}")
            adapter.show_message(MENU, f"{self._what}: {exc}", error=True)

    def _run(self) -> None:
        try:
            result = flag(self._data, should_cancel=self._is_cancelled)
        except ParseError as exc:
            self.error = exc
            _notify(f"{self._what}: {exc}", level="error")
            return
        except AnalysisCancelled:
            adapter.log("info", f"{MENU}: analysis cancelled")
            return
        self.result = result
        if self._screen and not result.slice.wire_sources:
            _notify(f"{result.handler}: no wire-source API calls found by the screen; feed a backward slice "
                    "through Flag From Fact File for a path-precise verdict.")
        _present(self._bv, result)


def _run_flag(bv: Any, data: Dict[str, Any], *, screen: bool, what: str) -> Optional[Verdict]:
    """Start the analysis task.  Errors are reported from the task itself, not read back here.

    On the real API the task runs asynchronously, so the returned value is ``None``
    unless the task has already finished (as it has with a synchronous runner).
    """
    task = _FlagTask(bv, data, screen, what)
    task.start()
    return task.result


def flag_from_file(bv: Any) -> Optional[Verdict]:
    """Command: read a handler fact file (slice JSON) and flag it."""
    path = bn.get_open_filename_input("Open a wire-identity fact file (slice JSON)", "JSON (*.json)")
    if not path:
        return None
    try:
        data = adapter.load_fact_file(str(path))
    except ParseError as exc:
        _notify(f"Could not flag the fact file: {exc}", level="error")
        return None
    return _run_flag(bv, data, screen=False, what="Could not flag the fact file")


def screen_function(bv: Any, func: Any) -> Optional[Verdict]:
    """Command: screen the current function from its call graph (a coarse pre-filter)."""
    if bv is None or func is None:
        raise ValueError("Screen Function needs a view and a function")
    data = adapter.collect_from_function(bv, func)
    return _run_flag(bv, data, screen=True, what="Could not screen the function")


def show_reference(bv: Any) -> None:
    """Command: show the recognized source kinds."""
    adapter.show_report(bv, f"{MENU}: source kinds", source_reference(), source_reference())


def fact_result_json(data: Dict[str, Any]) -> str:
    """The tool-shaped JSON result for ``data`` (used by tests and callers, not a command)."""
    return json.dumps(to_dict(flag(data)), indent=2, ensure_ascii=False) + "\n"


def _safe(action: Callable) -> Callable:
    @functools.wraps(action)
    def wrapper(*args):
        try:
            return action(*args)
        except Exception as exc:
            adapter.log("error", f"{action.__name__} failed: {exc}\n{traceback.format_exc()}")
            adapter.show_message(MENU, str(exc), error=True)
            return None
    return wrapper


def _safe_check(check: Callable) -> Callable:
    @functools.wraps(check)
    def wrapper(*args) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False
    return wrapper


def _has_view(bv) -> bool:
    return bv is not None


def _has_function(bv, func) -> bool:
    return bv is not None and func is not None


COMMANDS = (
    ("register", "Flag From Fact File...", "Flag a handler from a supplied backward-slice fact file (JSON)",
     flag_from_file, _has_view),
    ("register_for_function", "Screen Function for Wire-Identity Trust",
     "Screen the current function's call graph for the wire-identity-trust pattern", screen_function, _has_function),
    ("register", "Show Source-Kind Reference", "List the source kinds the flagger recognizes",
     show_reference, _has_view),
)


def register() -> None:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:  # the commands work with the defaults; do not lose them over a settings problem
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for method, name, description, action, check in COMMANDS:
        getattr(bn.PluginCommand, method)(f"{MENU}\\{name}", description, _safe(action), _safe_check(check))
