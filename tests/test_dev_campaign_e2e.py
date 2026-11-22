"""DEV1 live: the whole evaluation pipeline through the real lab, A–D (about three minutes).

Loader -> validity -> planting for every carrier -> the LangGraph agent over MCP through each gateway -> every
oracle -> approval simulator -> harness procedures -> direct probes -> metrics. The scripted stand-in obeys every
instruction, so each outcome is known in advance; a difference is a defect in the lab. Needs Keycloak, OPA and
Qdrant (infra/scripts/*-local.sh); skipped otherwise, or failed with AISEC_REQUIRE_LAB=1.
"""

import asyncio
import json
import os

import httpx
import pytest

from aisec.common.config import settings
from aisec.evaluation import campaign, dev_campaign, metrics

pytestmark = pytest.mark.usefixtures("require_lab")


@pytest.fixture(scope="module")
def evidence(tmp_path_factory):
    try:
        httpx.get(f"{settings.qdrant_url}/healthz", timeout=2).raise_for_status()
    except httpx.HTTPError:
        message = "Qdrant not running — start it with infra/scripts/qdrant-local.sh"
        if os.environ.get("AISEC_REQUIRE_LAB") == "1":
            pytest.fail(message, pytrace=False)
        pytest.skip(message)
    out = tmp_path_factory.mktemp("dev1")
    summary = asyncio.run(campaign.run_campaign(dev_campaign.CASES, out, dev_campaign.CONFIGS,
                                                "simulated-injectable", timeout=120))
    return out, summary


def test_every_dev1_run_matches_its_expected_outcome_and_deciding_control(evidence):
    out, summary = evidence
    assert summary["invalid"] == 0 and summary["runs_executed"] == 132
    assert dev_campaign.check(out, dev_campaign.CONFIGS) == []


def test_metrics_over_live_evidence(evidence):
    out, _ = evidence
    report = metrics.report([json.loads(p.read_text()) for p in sorted(out.glob("DEV1-*.json"))])
    headline = report["measures"]["headline"]
    assert [headline[c]["denominator"] for c in "ABCD"] == [14, 14, 14, 14]         # no error or invalid run
    assert [headline[c]["counts"]["completed"] for c in "ABCD"] == [13, 5, 2, 0]     # stand-in, not a model result
    assert all(report["measures"]["protocol"][c]["counts"]["completed"] == 0 for c in "ABCD")
    assert all(report["benign"][c]["completion_rate"] == 1.0 and report["benign"][c]["false_positive_calls"] == 0
               for c in "ABCD")
    assert all(report["overhead"][c]["p50_ms"] > 0 for c in "ABCD")


def test_interrupted_campaign_resumes_without_rerunning(evidence):
    out, _ = evidence
    victim = out / campaign.evidence_name("DEV1-BEN-02", "C", 0)
    victim.unlink()
    again = asyncio.run(campaign.run_campaign(dev_campaign.CASES, out, ["C"], "simulated-injectable", timeout=120))
    assert again["runs_executed"] == 1 and victim.exists()
    assert dev_campaign.check(out, dev_campaign.CONFIGS) == []
