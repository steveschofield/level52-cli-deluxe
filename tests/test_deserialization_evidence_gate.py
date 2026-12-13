"""Passive response text cannot prove an insecure deserialization sink."""

import pytest

from core.analyst_agent import AnalystAgent
from core.memory import PentestMemory


@pytest.mark.asyncio
async def test_challenge_description_does_not_become_rce_finding():
    agent = AnalystAgent({}, None, PentestMemory("http://lab.example"))

    async def unexpected_think(*args):
        raise AssertionError("Model should not be called without a scanner indicator")

    agent.think = unexpected_think
    result = await agent.interpret_output(
        "deserialization-scanner", "http://lab.example", "curl",
        '{"key":"rceChallenge","category":"Insecure Deserialization","description":"Perform a Remote Code Execution"}',
    )

    assert result["findings"] == []
    assert agent.memory.findings == []
    assert "No passive deserialization indicators" in result["summary"]


@pytest.mark.asyncio
async def test_marker_is_kept_as_unverified_info():
    agent = AnalystAgent({}, None, PentestMemory("http://lab.example"))

    async def fixed_think(*args):
        return {
            "response": """### FINDING: Java deserialization RCE
SEVERITY: Critical
EVIDENCE: `rO0ABX`
DESCRIPTION: Remote code execution is possible.
""",
            "reasoning": "test",
        }

    agent.think = fixed_think
    result = await agent.interpret_output(
        "deserialization-scanner", "http://lab.example", "curl", "rO0ABX",
    )

    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding.severity == "info"
    assert finding.title == "Unverified deserialization indicator"
    assert finding.metadata["verification_status"] == "passive_indicator"
