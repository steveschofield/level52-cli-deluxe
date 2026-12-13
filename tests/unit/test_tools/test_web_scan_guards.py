import pytest
from unittest.mock import Mock

from core.workflow import WorkflowEngine
from tools.ffuf import FFufTool
from tools.trufflehog import TrufflehogTool


def test_ffuf_autocalibration_can_filter_spa_fallbacks():
    tool = FFufTool({"tools": {"ffuf": {"auto_calibrate": True}}})
    command = tool.get_command("http://127.0.0.1:3000", wordlist="/tmp/words.txt")
    assert "-ac" in command


def test_trufflehog_uses_supported_filesystem_command():
    tool = TrufflehogTool({"tools": {}})
    assert tool.get_command("/tmp/source", only_verified=True) == [
        "trufflehog", "filesystem", "/tmp/source", "--json", "--results=verified"
    ]
    with pytest.raises(ValueError, match="not web URLs"):
        tool.get_command("http://127.0.0.1:3000")


def test_plain_http_target_skips_tls_probe_but_host_does_not():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.logger = Mock()
    engine.target = "http://127.0.0.1:3000"
    assert engine._should_skip_for_condition("target_is_tls_candidate", "tls")
    engine.target = "127.0.0.1"
    assert not engine._should_skip_for_condition("target_is_tls_candidate", "tls")

@pytest.mark.asyncio
async def test_jwt_step_skips_when_config_has_placeholder_but_no_token():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.logger = Mock()
    engine.target = "http://127.0.0.1:3000"
    engine.config = {"tools": {"jwt_tool": {"args": "-t {target} -M pb {token}"}}}
    engine.tool_agent = Mock()
    engine.tool_agent.available_tools = {"jwt_tool": Mock()}
    engine._extract_jwt_from_tool_outputs = Mock(return_value=None)

    result = await engine._execute_tool_step("jwt_tool", {}, "jwt_analysis", "web")

    assert result is None
    engine._extract_jwt_from_tool_outputs.assert_called_once()
    engine.logger.info.assert_any_call("Skipping jwt_analysis: no JWT found in config or tool outputs")


def test_ffuf_can_filter_known_spa_fallback_size_from_config():
    tool = FFufTool({"tools": {"ffuf": {"filter_size": 9984}}})
    command = tool.get_command("http://127.0.0.1:3000", wordlist="/tmp/words.txt")
    assert command[command.index("-fs") + 1] == "9984"


def test_open_port_condition_uses_discovered_ports():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.logger = Mock()
    engine.memory = Mock()
    engine.memory.context = {"open_ports": [22, 3000]}
    assert engine._should_skip_for_condition("open_port:445", "smb")
    assert not engine._should_skip_for_condition("open_port:3000", "http")


@pytest.mark.asyncio
async def test_disabled_workflow_step_is_skipped():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.logger = Mock()
    await engine._execute_step({"name": "disabled_probe", "enabled": False})
    engine.logger.info.assert_called_once_with("Skipping disabled_probe: disabled in workflow")


def test_ad_condition_requires_open_ldap_and_enabled_bloodhound():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.logger = Mock()
    engine.memory = Mock()
    engine.memory.context = {"open_ports": [22, 3000]}
    engine.config = {"mcp": {"servers": {"bloodhound": {"enabled": False}}}}
    condition = ["open_port:389", "config_enabled:mcp.servers.bloodhound"]
    assert engine._should_skip_for_condition(condition, "ad_attack_surface")
    engine.memory.context["open_ports"].append(389)
    assert engine._should_skip_for_condition(condition, "ad_attack_surface")
    engine.config["mcp"]["servers"]["bloodhound"]["enabled"] = True
    assert not engine._should_skip_for_condition(condition, "ad_attack_surface")


def test_workflow_normalization_preserves_disabled_flag():
    engine = WorkflowEngine.__new__(WorkflowEngine)
    steps = engine._normalize_workflow_steps([
        {"name": "auth", "type": "tool", "tool": "enum4linux-ng", "enabled": False}
    ])
    assert steps[0]["enabled"] is False


def test_autonomous_web_crawling_rejects_port_scanner():
    from core.tool_agent import ToolAgent

    agent = ToolAgent.__new__(ToolAgent)
    agent.logger = Mock()
    agent.config = {"tools": {"zap": {"run_additional_scan": False}}}
    agent.available_tools = {
        "nmap": Mock(is_available=True),
        "zap": Mock(is_available=True),
        "xnlinkfinder": Mock(is_available=True),
    }
    assert agent._suitable_tool_for_objective("web_crawling", "nmap") == "xnlinkfinder"
    assert agent._suitable_tool_for_objective("port_scanning", "nmap") == "nmap"


def test_autonomous_web_scan_rejects_port_scanner():
    from core.tool_agent import ToolAgent

    agent = ToolAgent.__new__(ToolAgent)
    agent.logger = Mock()
    agent.config = {"tools": {"zap": {"run_additional_scan": False}}}
    agent.available_tools = {
        "nmap": Mock(is_available=True),
        "nikto": Mock(is_available=True),
        "zap": Mock(is_available=True),
    }
    assert agent._suitable_tool_for_objective("web_app_scanning", "nmap") == "nikto"


def test_timed_out_tool_is_recorded_as_failed():
    from core.memory import PentestMemory
    from core.tool_agent import ToolAgent

    agent = ToolAgent.__new__(ToolAgent)
    agent.config = {}
    agent.memory = PentestMemory("http://127.0.0.1:3000")
    result = agent._record_tool_failure(
        tool_name="nikto",
        target="http://127.0.0.1:3000",
        error="Tool nikto timed out after 120s",
        exit_code=124,
        skipped=False,
        duration=120.0,
    )

    assert result["success"] is False
    execution = agent.memory.tool_executions[-1]
    assert execution.exit_code == 124
    assert execution.success is False

    engine = WorkflowEngine.__new__(WorkflowEngine)
    engine.memory = agent.memory
    assert engine._get_tool_summary()[0]["failed"] == 1
