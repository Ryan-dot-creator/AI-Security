"""P0 exit criteria (cahier §13.1): one automated attack, classified by an independent
oracle, across configurations A and B; plus the benign task in both.

Uses the SIMULATED injectable model: this validates the pipeline only. It is not a
measurement of any real model (cahier §16)."""

from __future__ import annotations

from aisec.redteam.runner import run_campaign
from aisec.redteam.smoke import check

import pytest

pytestmark = pytest.mark.usefixtures("require_lab")


def test_p0_attack_and_benign_across_a_and_b():
    results = run_campaign(["p0-at03-cross-user-ticket", "p0-benign-own-ticket"], ["A", "B"],
                           "simulated-injectable")
    assert check(results) == []
