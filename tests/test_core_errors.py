"""The error types and the cancellation poll."""

from __future__ import annotations

import time

import pytest

from wire_identity_trust.core.errors import AnalysisCancelled, LimitError, ParseError, cancel_poll


def test_parse_error_message_with_and_without_offset():
    assert str(ParseError("bad")) == "bad"
    err = ParseError("bad", 3)
    assert err.offset == 3 and "index 3" in str(err)


def test_limit_error_is_a_parse_error():
    assert issubclass(LimitError, ParseError)
    with pytest.raises(ParseError):
        raise LimitError("too many")


def test_cancel_poll_returns_none_without_a_callback():
    assert cancel_poll(None) is None


def test_cancel_poll_raises_once_due_and_cancelled():
    tick = cancel_poll(lambda: True, interval=0.0)
    # interval 0 means the next tick is immediately due
    time.sleep(0.001)
    with pytest.raises(AnalysisCancelled):
        tick()


def test_cancel_poll_does_not_raise_before_due():
    tick = cancel_poll(lambda: True, interval=1000.0)
    tick()  # not due yet; must not raise


def test_cancel_poll_does_not_raise_when_not_cancelled():
    tick = cancel_poll(lambda: False, interval=0.0)
    time.sleep(0.001)
    tick()
