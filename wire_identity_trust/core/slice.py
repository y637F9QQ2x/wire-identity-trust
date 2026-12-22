"""Consume a supplied backward slice of an authorization-decision operand and test what it traces to.

The caller (any data-flow tool, for example Mole or Tanto, or your own MLIL-SSA
slice) produces the backward slice of the operand that drives an authorization
decision.  Every node in that slice is, by construction, something the operand
can depend on.  This module classifies each node's source kind and reports
whether the operand traces to a wire-supplied identity, and which decision site
the slice is rooted at.

It does no byte parsing: it reads only the structured slice the caller supplies.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .errors import AnalysisCancelled, ParseError, cancel_poll
from .facts import as_address, as_flag, first_present
from .sources import LOCAL, UNKNOWN, WIRE, SourceKind, classify

__all__ = ["MAX_SLICE_NODES", "SliceAnalysis", "SliceNode", "analyze_slice"]

#: Hard cap on the number of slice nodes processed.  A slice longer than this is a sign of a
#: runaway or adversarial fact table; the extra nodes are not silently dropped (a warning is
#: recorded and the counts say "at least N").
MAX_SLICE_NODES = 100_000


@dataclass(frozen=True)
class SliceNode:
    """One node of the backward slice: an identifier, its classified source, and where it is."""

    node: str
    source: SourceKind
    addr: Optional[int] = None
    decision: bool = False

    @property
    def is_wire(self) -> bool:
        return self.source.is_wire


@dataclass(frozen=True)
class SliceAnalysis:
    """What the backward slice traces to."""

    decision_node: Optional[str]
    decision_addr: Optional[int]
    nodes: Tuple[SliceNode, ...]
    wire_sources: Tuple[SliceNode, ...]
    local_sources: Tuple[SliceNode, ...]
    unknown_sources: Tuple[SliceNode, ...]
    total_nodes: int
    truncated: bool
    warnings: Tuple[str, ...]

    @property
    def reaches_wire(self) -> bool:
        """True when at least one node of the slice is a wire-supplied identity."""
        return bool(self.wire_sources)

    @property
    def primary_wire(self) -> Optional[SliceNode]:
        """The strongest wire source (highest severity, then first in slice order), or ``None``."""
        if not self.wire_sources:
            return None
        best_index = 0
        for index in range(1, len(self.wire_sources)):
            if self.wire_sources[index].source.severity > self.wire_sources[best_index].source.severity:
                best_index = index
        return self.wire_sources[best_index]


_SOURCE_KEYS = ("source_kind", "kind", "source", "source_class")
_NODE_KEYS = ("node", "var", "variable", "name", "id")
_ADDR_KEYS = ("addr", "address", "site")
_DECISION_KEYS = ("decision", "is_decision", "sink", "is_sink")


def _node_label(raw: object, index: int) -> str:
    if raw is None:
        return f"node_{index}"
    text = str(raw).strip()
    return text or f"node_{index}"


def _parse_node(entry: object, index: int, counts: List[int]) -> SliceNode:
    """Parse one slice node.  ``counts`` is ``[bad_source_kinds, bad_decision_flags]``, bumped in place."""
    if not isinstance(entry, dict):
        raise ParseError("each slice node must be an object", index)
    source_raw = first_present(entry, _SOURCE_KEYS)
    if not isinstance(source_raw, str) and any(key in entry for key in _SOURCE_KEYS):
        counts[0] += 1  # a source kind was supplied but is not a string: it cannot be classified
    source = classify(source_raw) if isinstance(source_raw, str) else classify("")
    decision_raw = first_present(entry, _DECISION_KEYS)
    decision_flag = as_flag(decision_raw)
    if decision_raw is not None and decision_flag is None:
        counts[1] += 1  # a decision flag was supplied but is not a boolean: read as not-the-decision
    decision = bool(decision_flag)
    return SliceNode(node=_node_label(first_present(entry, _NODE_KEYS), index), source=source,
                     addr=as_address(first_present(entry, _ADDR_KEYS)), decision=decision)


def analyze_slice(raw_slice: object, decision_site: object = None, *,
                  should_cancel: Optional[Callable[[], bool]] = None) -> SliceAnalysis:
    """Classify every node of ``raw_slice`` and report what the operand traces to.

    ``raw_slice`` is the list of slice-node objects the caller supplies.
    ``decision_site`` optionally names the authorization-decision site explicitly
    (a string, an int address, or an object with ``node`` / ``addr`` keys); when
    omitted the site is taken from a node flagged as the decision, else the first
    node.  ``should_cancel`` is an optional predicate a long analysis polls (via
    :func:`~wire_identity_trust.core.errors.cancel_poll`): it is checked once up
    front and periodically through the classification loop, so a background caller
    can interrupt a runaway slice.  Raises :class:`ParseError` on a non-list slice
    or a malformed node, or ``AnalysisCancelled`` when ``should_cancel`` says so.
    """
    if raw_slice is None:
        raw_slice = []
    if not isinstance(raw_slice, (list, tuple)):
        raise ParseError("authz_slice must be a list of slice nodes")

    if should_cancel is not None and should_cancel():
        raise AnalysisCancelled("slice analysis cancelled")
    tick = cancel_poll(should_cancel)

    warnings: List[str] = []
    total = len(raw_slice)
    truncated = total > MAX_SLICE_NODES
    if truncated:
        warnings.append(f"slice has {total} nodes; only the first {MAX_SLICE_NODES} were classified "
                        f"(at least {total} nodes present)")

    nodes: List[SliceNode] = []
    counts = [0, 0]
    for index in range(min(total, MAX_SLICE_NODES)):
        if tick is not None:
            tick()
        nodes.append(_parse_node(raw_slice[index], index, counts))
    prefix = "at least " if truncated else ""
    if counts[0]:
        warnings.append(f"{prefix}{counts[0]} slice node(s) gave a source kind that is not a string; they were "
                        "classified as unspecified (neither wire-supplied nor local), so a wire source could "
                        "have been dropped")
    if counts[1]:
        warnings.append(f"{prefix}{counts[1]} slice node(s) gave a decision flag that is not a boolean "
                        "(true/false or 0/1); they were not used as the decision site")

    wire = tuple(n for n in nodes if n.source.category == WIRE)
    local = tuple(n for n in nodes if n.source.category == LOCAL)
    unknown = tuple(n for n in nodes if n.source.category == UNKNOWN)

    decision_node, decision_addr = _resolve_decision(nodes, decision_site)

    return SliceAnalysis(decision_node=decision_node, decision_addr=decision_addr, nodes=tuple(nodes),
                         wire_sources=wire, local_sources=local, unknown_sources=unknown,
                         total_nodes=total, truncated=truncated, warnings=tuple(warnings))


def _resolve_decision(nodes: List[SliceNode], decision_site: object) -> Tuple[Optional[str], Optional[int]]:
    """Work out the authorization-decision site from an explicit hint or from the slice itself."""
    if isinstance(decision_site, dict):
        node = first_present(decision_site, _NODE_KEYS)
        addr = as_address(first_present(decision_site, _ADDR_KEYS))
        label = None if node is None else str(node).strip() or None
        if label is not None or addr is not None:
            return label, addr
    elif isinstance(decision_site, str) and decision_site.strip():
        return decision_site.strip(), None
    elif as_address(decision_site) is not None:
        return None, as_address(decision_site)

    for node in nodes:
        if node.decision:
            return node.node, node.addr
    if nodes:
        return nodes[0].node, nodes[0].addr
    return None, None
