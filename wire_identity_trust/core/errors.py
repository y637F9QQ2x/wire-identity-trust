"""Exception types raised by the core, and the cancellation poll of long analyses."""

from __future__ import annotations

import time
from typing import Callable, Optional

__all__ = ["POLL_INTERVAL", "AnalysisCancelled", "LimitError", "ParseError", "cancel_poll"]

#: Seconds between two questions a time-based poll asks the cancel callback.
POLL_INTERVAL = 0.05


class ParseError(Exception):
    """Malformed, missing or implausible analysis facts.

    This is the only exception the core raises for bad *input*; a malformed
    fact table never surfaces as ``KeyError``, ``IndexError``, ``TypeError``
    from attribute access or ``RecursionError``.  ``offset`` is the position
    (an index into the slice, when known) the problem was detected at.
    """

    def __init__(self, message: str, offset: Optional[int] = None) -> None:
        self.message = message
        self.offset = offset
        super().__init__(message if offset is None else f"{message} (at index {offset})")


class LimitError(ParseError):
    """A hard cap on a count or nesting depth was exceeded."""


class AnalysisCancelled(Exception):
    """Raised by a long-running analysis when the caller asked it to stop."""


def cancel_poll(should_cancel: Optional[Callable[[], bool]], message: str = "analysis cancelled",
                interval: float = POLL_INTERVAL) -> Optional[Callable[[], None]]:
    """A ``tick`` for a long analysis: asks ``should_cancel`` at most every ``interval`` seconds.

    The tick raises :class:`AnalysisCancelled` once ``should_cancel`` says so;
    ``None`` when there is no callback to ask.
    """
    if should_cancel is None:
        return None
    due = time.monotonic() + interval

    def tick() -> None:
        nonlocal due
        now = time.monotonic()
        if now >= due:
            due = now + interval
            if should_cancel():
                raise AnalysisCancelled(message)

    return tick
