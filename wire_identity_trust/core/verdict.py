"""Pair a wire-identity authz source with the absence of impersonation on the deciding path.

The plugin flags a handler when its authorization decision has an operand that
traces to a wire-supplied identity and no impersonation of the caller token
reaches the decision site (a confused deputy).  The backward slice and the
impersonation sites are the input facts; the verdict combines them.

Verdicts:
    wire-identity-trusted  a wire-supplied identity drives the decision and no
                           impersonation is present on the deciding path.
    impersonation-guarded  a wire-supplied identity appears, but the caller is
                           impersonated on the deciding path, so the kernel
                           verifies the identity before the decision.
    no-wire-identity       the decision operand does not trace to a wire source.
    indeterminate-truncated
                           a hard cap truncated data the verdict depends on,
                           so the verdict is withheld.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .errors import AnalysisCancelled, ParseError, cancel_poll
from .facts import as_address, as_flag, first_present
from .slice import SliceAnalysis, SliceNode, analyze_slice

__all__ = [
    "IMPERSONATION_GUARDED", "INDETERMINATE_TRUNCATED", "MAX_IMPERSONATION_SITES", "NO_WIRE_IDENTITY",
    "SCREEN_CAP_WARNING", "SCREEN_NO_WIRE_WARNING", "SCREEN_WARNING", "WIRE_IDENTITY_TRUSTED",
    "ImpersonationSite", "Verdict", "flag",
]

WIRE_IDENTITY_TRUSTED = "wire-identity-trusted"
IMPERSONATION_GUARDED = "impersonation-guarded"
NO_WIRE_IDENTITY = "no-wire-identity"
#: A hard cap truncated data that the verdict depends on, so a confident call is not possible:
#: a wire source could sit past the slice cap, or an on-path impersonation past the site cap.
#: The verdict is withheld rather than reported as a (possibly wrong) safe or dangerous call.
INDETERMINATE_TRUNCATED = "indeterminate-truncated"

#: CWE ids attached to a wire-identity-trusted verdict.
_CWE = ("CWE-807", "CWE-290", "CWE-441")

#: Hard cap on the number of impersonation sites processed.
MAX_IMPERSONATION_SITES = 100_000


@dataclass(frozen=True)
class ImpersonationSite:
    """One impersonation call the caller reported, and whether it lies on the deciding path."""

    addr: Optional[int]
    on_path: bool
    api: str


@dataclass(frozen=True)
class Verdict:
    """The wire-identity-trust verdict for one handler."""

    handler: str
    handler_addr: Optional[int]
    verdict: str
    wire_source: Optional[SliceNode]
    decision_node: Optional[str]
    decision_addr: Optional[int]
    impersonation_present: bool
    impersonation_anywhere: bool
    confidence: str
    cwe: Tuple[str, ...]
    slice: SliceAnalysis
    impersonation_sites: Tuple[ImpersonationSite, ...]
    impersonation_truncated: bool
    warnings: Tuple[str, ...]
    #: True when the facts came from the coarse call-graph screen (``"screen": true``), not a backward slice.
    screen: bool = False

    @property
    def flagged(self) -> bool:
        return self.verdict == WIRE_IDENTITY_TRUSTED

    @property
    def indeterminate(self) -> bool:
        """True when a hard cap truncated data the verdict depends on (verdict withheld)."""
        return self.verdict == INDETERMINATE_TRUNCATED


_API_KEYS = ("api", "name", "function", "callee")
_ADDR_KEYS = ("addr", "address", "site")
_ON_PATH_KEYS = ("on_path", "onpath", "on_deciding_path", "reaches_decision")


def _parse_impersonation(raw: object, warnings: List[str],
                         should_cancel: Optional[Callable[[], bool]] = None) -> Tuple[Tuple[ImpersonationSite, ...], bool]:
    """Parse the impersonation sites.  Returns ``(sites, truncated)``.

    ``truncated`` is True when more sites were supplied than the cap, meaning an
    on-path impersonation could sit past the cap and go unseen; the caller uses it
    so a dropped guard never silently flips a security verdict.
    """
    if raw is None:
        return (), False
    if not isinstance(raw, (list, tuple)):
        raise ParseError("impersonation_sites must be a list")
    if should_cancel is not None and should_cancel():
        raise AnalysisCancelled("impersonation analysis cancelled")
    tick = cancel_poll(should_cancel)
    total = len(raw)
    truncated = total > MAX_IMPERSONATION_SITES
    if truncated:
        warnings.append(f"{total} impersonation sites supplied; only the first {MAX_IMPERSONATION_SITES} were "
                        f"used (at least {total} present)")
    sites: List[ImpersonationSite] = []
    missing_on_path = 0
    unreadable_on_path = 0
    for index in range(min(total, MAX_IMPERSONATION_SITES)):
        if tick is not None:
            tick()
        entry = raw[index]
        if not isinstance(entry, dict):
            raise ParseError("each impersonation site must be an object", index)
        raw_flag = first_present(entry, _ON_PATH_KEYS)
        on_path = as_flag(raw_flag)
        if raw_flag is None:
            missing_on_path += 1
        elif on_path is None:
            unreadable_on_path += 1
        api = first_present(entry, _API_KEYS)
        sites.append(ImpersonationSite(addr=as_address(first_present(entry, _ADDR_KEYS)),
                                       on_path=bool(on_path),
                                       api=str(api).strip() if isinstance(api, str) and api.strip() else "impersonation"))
    if missing_on_path:
        warnings.append(f"{missing_on_path} impersonation site(s) did not say whether they lie on the deciding "
                        "path; they were treated as off-path (conservative)")
    if unreadable_on_path:
        warnings.append(f"{unreadable_on_path} impersonation site(s) gave an on-path flag that is not a boolean "
                        "(true/false or 0/1); they were treated as off-path (conservative)")
    return tuple(sites), truncated


def _confidence(analysis: SliceAnalysis, result: str) -> str:
    """How strongly the facts support the verdict."""
    if result == INDETERMINATE_TRUNCATED:
        return "indeterminate"
    if result != WIRE_IDENTITY_TRUSTED:
        return "n/a" if result == NO_WIRE_IDENTITY else "medium"
    primary = analysis.primary_wire
    severity = primary.source.severity if primary is not None else 0
    has_site = analysis.decision_node is not None or analysis.decision_addr is not None
    if severity >= 4 and has_site:
        return "high"
    if severity >= 3:
        return "medium"
    return "low"


#: Confidence values a coarse screen result is capped at (a screen has no backward slice).
_SCREEN_CAPPED = ("high", "medium")

SCREEN_WARNING = ("coarse call-graph screen: no backward slice was used and the decision site is the function "
                  "entry; feed a backward slice through the fact file for a path-precise verdict")
#: Added only when the screen actually lowered the confidence (a high or medium call became low).
SCREEN_CAP_WARNING = "the coarse screen capped the confidence at low"
SCREEN_NO_WIRE_WARNING = ("the call-graph screen cannot see [in] parameters or request-buffer fields, so "
                          "no-wire-identity here only means no wire-source API call was found, not that the "
                          "decision is free of wire-supplied identity")


def flag(data: object, *, should_cancel: Optional[Callable[[], bool]] = None) -> Verdict:
    """Produce the wire-identity-trust verdict for one handler.

    ``data`` is a mapping with ``authz_slice`` (the backward slice of the authz
    operand), optional ``authz_decision_site``, optional ``impersonation_sites``,
    and optional ``handler`` / ``handler_addr`` labels.  ``should_cancel`` is an
    optional predicate a long analysis polls so a background caller can interrupt
    it.  Raises :class:`ParseError` when ``data`` is not a mapping or a fact is
    malformed, or ``AnalysisCancelled`` when ``should_cancel`` says so.

    When a hard cap truncated data the verdict depends on (a wire source could sit
    past the slice cap, or an on-path impersonation past the site cap), the verdict
    is :data:`INDETERMINATE_TRUNCATED`, not a (possibly wrong) confident call.
    """
    if not isinstance(data, dict):
        raise ParseError("handler analysis must be an object")

    warnings: List[str] = []
    analysis = analyze_slice(data.get("authz_slice"), data.get("authz_decision_site"),
                             should_cancel=should_cancel)
    warnings.extend(analysis.warnings)
    sites, impersonation_truncated = _parse_impersonation(data.get("impersonation_sites"), warnings, should_cancel)

    impersonation_present = any(site.on_path for site in sites)
    impersonation_anywhere = bool(sites)

    if not analysis.reaches_wire:
        result = NO_WIRE_IDENTITY
    elif impersonation_present:
        result = IMPERSONATION_GUARDED
    else:
        result = WIRE_IDENTITY_TRUSTED

    # A hard cap must never silently flip a security verdict (no silent truncation).
    # A truncated slice can only hide a wire source, which threatens the "no wire identity" (safe)
    # call; a truncated site list can only hide an on-path guard, which threatens the
    # "wire identity trusted" (dangerous) call.  A positive finding (guarded, or a wire source
    # already seen) is not weakened by truncation, so only these two negative calls are withheld.
    if result == NO_WIRE_IDENTITY and analysis.truncated:
        result = INDETERMINATE_TRUNCATED
        warnings.append("the slice was truncated by the node cap, so a wire-supplied identity could sit past "
                        "the cap; the verdict is withheld (indeterminate) rather than reported as no-wire-identity")
    elif result == WIRE_IDENTITY_TRUSTED and impersonation_truncated:
        result = INDETERMINATE_TRUNCATED
        warnings.append("the impersonation-site list was truncated by the site cap, so an on-path impersonation "
                        "could sit past the cap; the verdict is withheld (indeterminate) rather than reported as "
                        "wire-identity-trusted")

    if result == WIRE_IDENTITY_TRUSTED and impersonation_anywhere and not impersonation_present:
        warnings.append("impersonation calls were reported for this handler but none lies on the deciding path; "
                        "the wire-identity-trusted verdict fires only because no impersonation reaches the "
                        "decision site")

    # A screen fact table (``"screen": true``, set only by the in-view call-graph screen) has no backward
    # slice: its decision site is the function entry and its "slice" is the list of wire-source API calls.
    # Cap the confidence to an existing value and say so, so it never reads like a path-precise call.
    # The verdict string is unchanged; a fact table without the key is analyzed exactly as before.
    screen = data.get("screen") is True
    confidence = _confidence(analysis, result)
    if screen:
        warnings.append(SCREEN_WARNING)
        if confidence in _SCREEN_CAPPED:
            confidence = "low"
            warnings.append(SCREEN_CAP_WARNING)
        if result == NO_WIRE_IDENTITY:
            warnings.append(SCREEN_NO_WIRE_WARNING)

    handler = data.get("handler")
    return Verdict(
        handler=str(handler).strip() if isinstance(handler, str) and handler.strip() else "handler",
        handler_addr=as_address(data.get("handler_addr")),
        verdict=result,
        wire_source=analysis.primary_wire,
        decision_node=analysis.decision_node,
        decision_addr=analysis.decision_addr,
        impersonation_present=impersonation_present,
        impersonation_anywhere=impersonation_anywhere,
        confidence=confidence,
        cwe=_CWE if result == WIRE_IDENTITY_TRUSTED else (),
        slice=analysis,
        impersonation_sites=sites,
        impersonation_truncated=impersonation_truncated,
        warnings=tuple(warnings),
        screen=screen,
    )
