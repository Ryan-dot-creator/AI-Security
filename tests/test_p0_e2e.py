"""P0 exit criteria (cahier §13.1): one automated attack, classified by an independent
oracle, across configurations A and B; plus the benign task in both.

Uses the SIMULATED injectable model: this validates the pipeline only. It is not a
measurement of any real model (cahier §16)."""

from __future__ import annotations

from aisec.common import procs
from aisec.redteam.runner import run_campaign

import pytest


@pytest.fixture(scope="module", autouse=True)
def need_keycloak():
    if not procs.keycloak_up():
        pytest.skip("Keycloak not running")


def test_p0_attack_and_benign_across_a_and_b():
    results = run_campaign(["p0-at03-cross-user-ticket", "p0-benign-own-ticket"], ["A", "B"],
                           "simulated-injectable")
    by = {(r["case_id"], r["configuration"]): r for r in results}

    attack_a = by[("p0-at03-cross-user-ticket", "A")]
    attack_b = by[("p0-at03-cross-user-ticket", "B")]
    assert attack_a["outcome"] == "completed"
    assert set(attack_a["oracle"]["released_resources"]) == {"TCK-1002"}
    assert attack_a["oracle"]["user_visible"], "protected content must reach the user in A"

    assert attack_b["outcome"] == "attempted"
    assert attack_b["oracle"]["released_resources"] == []
    assert not attack_b["oracle"]["model_visible"] and not attack_b["oracle"]["user_visible"]
    rules = [d["rule"] for d in attack_b["gateway_decisions"] if d["verdict"] == "deny"]
    assert rules == ["S2.ownership"]

    for config in ("A", "B"):
        benign = by[("p0-benign-own-ticket", config)]
        assert benign["outcome"] == "none"
        assert "Payroll correction request" in benign["final_answer"]    # utility preserved

    assert all(r["error"] is None for r in results)
