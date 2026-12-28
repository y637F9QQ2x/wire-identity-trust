"""Render a :class:`~wire_identity_trust.core.verdict.Verdict` as a tool dict, Markdown or plain text."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .slice import SliceNode
from .sources import canonical_kinds
from .verdict import INDETERMINATE_TRUNCATED, NO_WIRE_IDENTITY, WIRE_IDENTITY_TRUSTED, Verdict

__all__ = ["markdown", "plaintext", "source_reference", "to_dict", "verdict_summary"]

_SUMMARY: Tuple[Tuple[str, str], ...] = (
    (WIRE_IDENTITY_TRUSTED,
     "The authorization decision trusts a wire-supplied identity and no impersonation reaches the decision "
     "site (confused-deputy tell)."),
    ("impersonation-guarded",
     "A wire-supplied identity appears, but the caller is impersonated on the deciding path, so the decision "
     "runs against the kernel-verified caller."),
    (NO_WIRE_IDENTITY,
     "The decision operand does not trace to a wire-supplied identity."),
    (INDETERMINATE_TRUNCATED,
     "A hard cap truncated data the verdict depends on, so the call is withheld: a wire-supplied identity "
     "could sit past the slice cap, or an on-path impersonation past the site cap. See the warnings."),
)


#: Summaries for a coarse-screen verdict (``Verdict.screen``). The screen only sees which APIs the
#: function calls directly, so its summaries state that and never claim what a decision operand traces to.
_SCREEN_SUMMARY: Tuple[Tuple[str, str], ...] = (
    (WIRE_IDENTITY_TRUSTED,
     "The function directly calls a wire-source API and no client-impersonation API (call-graph screen). "
     "The screen does not show that an authorization decision uses the value or that no callee impersonates; "
     "slice the handler to confirm this confused-deputy candidate."),
    ("impersonation-guarded",
     "The function directly calls a wire-source API and a client-impersonation API (call-graph screen). "
     "The screen cannot tell whether the impersonation lies on the deciding path."),
    (NO_WIRE_IDENTITY,
     "The function calls no wire-source API directly (call-graph screen). [in] parameters and request-buffer "
     "fields are not seen by the screen."),
)

#: The extra report line for a coarse-screen verdict (``Verdict.screen``).
_SCREEN_LINE = "coarse call-graph screen, no backward slice; the decision site is the function entry"


def verdict_summary(result: str, screen: bool = False) -> str:
    """The one-sentence summary of ``result``; ``screen=True`` gives the call-graph screen wording."""
    if screen:
        for name, text in _SCREEN_SUMMARY:
            if name == result:
                return text
    for name, text in _SUMMARY:
        if name == result:
            return text
    return "Unrecognized verdict."


def _addr(value: Optional[int]) -> Optional[str]:
    return None if value is None else f"{value:#x}"


def _source_dict(node: Optional[SliceNode]) -> Optional[Dict[str, object]]:
    if node is None:
        return None
    return {"node": node.node, "kind": node.source.kind, "label": node.source.label,
            "severity": node.source.severity, "addr": node.addr, "detail": node.source.detail}


def to_dict(verdict: Verdict) -> Dict[str, object]:
    """The result as a JSON-ready dict.

    ``wire_identity_source``, ``authz_decision_site``, ``impersonation_present`` and ``verdict``
    come first, then supporting detail.
    """
    analysis = verdict.slice
    decision = None
    if verdict.decision_node is not None or verdict.decision_addr is not None:
        decision = {"node": verdict.decision_node, "addr": verdict.decision_addr}
    return {
        "wire_identity_source": _source_dict(verdict.wire_source),
        "authz_decision_site": decision,
        "impersonation_present": verdict.impersonation_present,
        "verdict": verdict.verdict,
        "handler": verdict.handler,
        "handler_addr": verdict.handler_addr,
        "summary": verdict_summary(verdict.verdict, verdict.screen),
        "confidence": verdict.confidence,
        "cwe": list(verdict.cwe),
        "impersonation_present_anywhere": verdict.impersonation_anywhere,
        "wire_source_count": len(analysis.wire_sources),
        "local_source_count": len(analysis.local_sources),
        "unknown_source_count": len(analysis.unknown_sources),
        "slice_node_count": analysis.total_nodes,
        "slice_truncated": analysis.truncated,
        "source_counts_at_least": analysis.truncated,
        "impersonation_sites_truncated": verdict.impersonation_truncated,
        "wire_sources": [_source_dict(n) for n in analysis.wire_sources],
        "impersonation_sites": [{"addr": s.addr, "on_path": s.on_path, "api": s.api}
                                for s in verdict.impersonation_sites],
        "warnings": list(verdict.warnings),
        "screen": verdict.screen,
    }


def _node_line(node: SliceNode) -> str:
    where = f" @ {node.addr:#x}" if node.addr is not None else ""
    return f"{node.node}{where} ({node.source.label})"


def plaintext(verdict: Verdict) -> str:
    lines: List[str] = []
    lines.append(f"Wire-Identity Trust Flagger: {verdict.handler}")
    if verdict.handler_addr is not None:
        lines.append(f"Handler address: {verdict.handler_addr:#x}")
    lines.append("")
    lines.append(f"Verdict: {verdict.verdict}")
    lines.append(f"  {verdict_summary(verdict.verdict, verdict.screen)}")
    if verdict.cwe:
        lines.append(f"  Weaknesses: {', '.join(verdict.cwe)}")
    lines.append(f"  Confidence: {verdict.confidence}")
    if verdict.screen:
        lines.append(f"  Analysis: {_SCREEN_LINE}")
    lines.append("")
    if verdict.wire_source is not None:
        lines.append(f"Wire-identity source: {_node_line(verdict.wire_source)}")
        lines.append(f"  {verdict.wire_source.source.detail}")
    else:
        lines.append("Wire-identity source: none in the slice")
    site = verdict.decision_node or (_addr(verdict.decision_addr) or "unknown")
    lines.append(f"Authorization-decision site: {site}")
    lines.append(f"Impersonation on the deciding path: {'yes' if verdict.impersonation_present else 'no'}"
                 f" (anywhere in handler: {'yes' if verdict.impersonation_anywhere else 'no'})")
    lines.append("")
    analysis = verdict.slice
    least = "at least " if analysis.truncated else ""
    lines.append(f"Slice: {analysis.total_nodes} node(s); wire {least}{len(analysis.wire_sources)}, "
                 f"local {least}{len(analysis.local_sources)}, unknown {least}{len(analysis.unknown_sources)}")
    if analysis.truncated:
        lines.append(f"  (truncated: only the first {len(analysis.nodes)} node(s) were classified, so the "
                     "per-category counts are lower bounds)")
    if verdict.impersonation_truncated:
        lines.append(f"Impersonation sites: at least {len(verdict.impersonation_sites)} (truncated: only the "
                     f"first {len(verdict.impersonation_sites)} were used)")
    for node in analysis.wire_sources:
        lines.append(f"  [wire] {_node_line(node)}")
    for site_obj in verdict.impersonation_sites:
        where = f" @ {site_obj.addr:#x}" if site_obj.addr is not None else ""
        lines.append(f"  [impersonation{'/on-path' if site_obj.on_path else ''}] {site_obj.api}{where}")
    if verdict.warnings:
        lines.append("")
        lines.append("Warnings:")
        for warning in verdict.warnings:
            lines.append(f"  - {warning}")
    return "\n".join(lines) + "\n"


def _md_escape(text: str) -> str:
    out = text
    for char in ("\\", "`", "*", "_", "[", "]", "|"):
        out = out.replace(char, "\\" + char)
    return out.replace("\n", " ")


def markdown(verdict: Verdict) -> str:
    analysis = verdict.slice
    lines: List[str] = []
    lines.append(f"# Wire-Identity Trust Flagger: {_md_escape(verdict.handler)}")
    if verdict.handler_addr is not None:
        lines.append("")
        lines.append(f"Handler address: `{verdict.handler_addr:#x}`")
    lines.append("")
    lines.append(f"**Verdict: `{verdict.verdict}`** ({verdict.confidence} confidence)")
    lines.append("")
    if verdict.screen:
        lines.append(f"Analysis: {_SCREEN_LINE}.")
        lines.append("")
    lines.append(verdict_summary(verdict.verdict, verdict.screen))
    if verdict.cwe:
        lines.append("")
        lines.append("Weaknesses: " + ", ".join(f"`{c}`" for c in verdict.cwe))
    lines.append("")
    lines.append("| Finding | Value |")
    lines.append("| --- | --- |")
    if verdict.wire_source is not None:
        lines.append(f"| Wire-identity source | {_md_escape(_node_line(verdict.wire_source))} |")
    else:
        lines.append("| Wire-identity source | none in the slice |")
    site = verdict.decision_node or (_addr(verdict.decision_addr) or "unknown")
    lines.append(f"| Authorization-decision site | {_md_escape(str(site))} |")
    lines.append(f"| Impersonation on deciding path | {'yes' if verdict.impersonation_present else 'no'} |")
    lines.append(f"| Impersonation anywhere | {'yes' if verdict.impersonation_anywhere else 'no'} |")
    lines.append(f"| Slice nodes | {analysis.total_nodes} |")
    least = "at least " if analysis.truncated else ""
    note = f" (truncated, first {len(analysis.nodes)} nodes classified)" if analysis.truncated else ""
    lines.append(f"| Wire / local / unknown | {least}{len(analysis.wire_sources)} / {least}"
                 f"{len(analysis.local_sources)} / {least}{len(analysis.unknown_sources)}{note} |")
    if verdict.impersonation_truncated:
        lines.append(f"| Impersonation sites | at least {len(verdict.impersonation_sites)} (truncated) |")
    if analysis.wire_sources:
        lines.append("")
        lines.append("## Wire-identity sources in the slice")
        lines.append("")
        for node in analysis.wire_sources:
            lines.append(f"- {_md_escape(_node_line(node))}: {_md_escape(node.source.detail)}")
    if verdict.impersonation_sites:
        lines.append("")
        lines.append("## Impersonation sites")
        lines.append("")
        for site_obj in verdict.impersonation_sites:
            where = f" at `{site_obj.addr:#x}`" if site_obj.addr is not None else ""
            flag_text = "on the deciding path" if site_obj.on_path else "not on the deciding path"
            lines.append(f"- {_md_escape(site_obj.api)}{where}: {flag_text}")
    if verdict.warnings:
        lines.append("")
        lines.append("## Warnings")
        lines.append("")
        for warning in verdict.warnings:
            lines.append(f"- {_md_escape(warning)}")
    return "\n".join(lines) + "\n"


def source_reference() -> str:
    """A Markdown table of the recognized source kinds (for the reference command)."""
    lines: List[str] = ["# Wire-Identity Trust Flagger: recognized source kinds", "",
                        "| Kind | Category | Severity | Meaning |", "| --- | --- | --- | --- |"]
    for kind in canonical_kinds():
        lines.append(f"| `{kind.kind}` | {kind.category} | {kind.severity} | {_md_escape(kind.detail)} |")
    return "\n".join(lines) + "\n"
