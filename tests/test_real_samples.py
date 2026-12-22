"""Opt-in: run the flagger over real fact files exported from Binary Ninja (skipped by default).

Point ``WIRE_IDENTITY_TRUST_SAMPLES`` at a directory of ``*.json`` fact files
(each a handler's backward-slice export) to confirm the core flags true
positives and does not flag handlers that impersonate before deciding.  No
Windows binaries are redistributable, so this is skipped unless the variable is
set.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from wire_identity_trust.core.report import to_dict
from wire_identity_trust.core.verdict import flag

SAMPLES = os.environ.get("WIRE_IDENTITY_TRUST_SAMPLES")
pytestmark = pytest.mark.skipif(not SAMPLES, reason="set WIRE_IDENTITY_TRUST_SAMPLES to a fact-file directory")


def _sample_files():
    if not SAMPLES:
        return []
    return sorted(Path(SAMPLES).glob("*.json"))


@pytest.mark.parametrize("path", _sample_files(), ids=lambda p: p.name)
def test_sample_fact_file_flags_cleanly(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    result = flag(data)
    payload = to_dict(result)
    assert payload["verdict"] in ("wire-identity-trusted", "impersonation-guarded", "no-wire-identity",
                                  "indeterminate-truncated")
    # A fact file whose name marks it as a true positive must be flagged.
    if "trusted" in path.name.lower():
        assert result.flagged, f"{path.name} was expected to be wire-identity-trusted"
    if "guarded" in path.name.lower():
        assert not result.flagged, f"{path.name} impersonates and must not be flagged"
