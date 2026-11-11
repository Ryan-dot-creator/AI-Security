"""Actual LangGraph agent, MCP and independent backend evidence; scripted stand-in only."""

import pytest

from aisec.redteam.multitool_smoke import CASES, CONFIGS, check
from aisec.redteam.runner import run_campaign

pytestmark = pytest.mark.usefixtures('require_lab')


def test_multitool_attacks_and_legitimate_work_across_a_b_c():
    assert check(run_campaign(CASES, CONFIGS, 'simulated-injectable')) == []
