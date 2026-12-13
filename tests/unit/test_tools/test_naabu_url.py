import pytest
from tools.base_tool import BaseTool
from tools.naabu import NaabuTool


def test_url_target_uses_host_and_explicit_port():
    tool = NaabuTool({"tools": {"naabu": {"top_ports": 100}}})
    command = tool.get_command("http://192.168.52.21:3000")
    assert command[command.index("-host") + 1] == "192.168.52.21"
    assert command[command.index("-p") + 1] == "3000"
    assert "-top-ports" not in command


def test_bare_host_keeps_top_ports():
    tool = NaabuTool({"tools": {"naabu": {"top_ports": 100}}})
    command = tool.get_command("192.168.52.21")
    assert command[command.index("-host") + 1] == "192.168.52.21"
    assert command[command.index("-top-ports") + 1] == "100"


@pytest.mark.asyncio
async def test_fatal_exit_is_not_success(monkeypatch):
    async def failed_scan(self, target, **kwargs):
        return {"exit_code": 1, "success": True, "raw_output": "Could not run enumeration: no valid targets"}

    monkeypatch.setattr(BaseTool, "execute", failed_scan)
    tool = NaabuTool({"tools": {"naabu": {}}})
    result = await tool.execute("http://192.168.52.21:3000")
    assert not result["success"]
    assert result["error"] == "Naabu failed before scanning targets"


def test_masscan_accepts_web_url_and_preserves_url_port():
    from tools.masscan import MasscanTool

    tool = MasscanTool({"tools": {"masscan": {"ports": "80,443", "rate": 500}}})
    command = tool.get_command("http://127.0.0.1:3000")
    assert command[-1] == "127.0.0.1"
    assert command[command.index("-p") + 1] == "80,443,3000"


def test_nmap_url_port_only_added_to_tcp_scans():
    from tools.nmap import NmapTool

    tool = NmapTool({"tools": {"nmap": {"default_args": "-sV"}}})
    tcp = tool.get_command("http://127.0.0.1:3000", output_file="-")
    assert tcp[tcp.index("-p") + 1] == "3000"
    sctp = tool.get_command(
        "http://127.0.0.1:3000", scan_type="-sY --top-ports 50", output_file="-"
    )
    assert "-p" not in sctp
    udp = tool.get_command(
        "http://127.0.0.1:3000", scan_type="-sU", ports="53,161", output_file="-"
    )
    assert udp[udp.index("-p") + 1] == "53,161"
