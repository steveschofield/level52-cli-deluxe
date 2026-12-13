"""
naabu tool wrapper for fast port scanning
"""

import json
from urllib.parse import urlparse
from typing import Dict, Any, List

from tools.base_tool import BaseTool


class NaabuTool(BaseTool):
    """naabu port scanner wrapper"""

    def __init__(self, config):
        super().__init__(config)
        self.tool_name = "naabu"

    def is_success_exit_code(self, exit_code: int) -> bool:
        # naabu also uses 1 when a scan finds no open ports.
        return exit_code in (0, 1)

    async def execute(self, target: str, **kwargs) -> Dict[str, Any]:
        result = await super().execute(target, **kwargs)
        output = (result.get("raw_output") or "") + (result.get("error") or "")
        if result.get("exit_code") == 1 and "Could not run enumeration" in output:
            result["success"] = False
            result["error"] = "Naabu failed before scanning targets"
        return result

    def get_command(self, target: str, **kwargs) -> List[str]:
        """Build naabu command"""
        config = self.config.get("tools", {}).get("naabu", {})

        command = ["naabu", "-json"]

        # Rate limit
        rate = config.get("rate", 1000)
        if rate:
            command.extend(["-rate", str(rate)])

        # Naabu accepts hosts, not full URLs. Preserve an explicit URL port.
        parsed = urlparse(target)
        host = parsed.hostname if parsed.scheme in {"http", "https"} else target
        target_port = parsed.port if parsed.scheme in {"http", "https"} else None

        # Port selection: prefer explicit ports, fall back to top ports.
        ports = config.get("ports")
        if target_port and not kwargs.get("from_file"):
            selected = [p.strip() for p in str(ports).split(",") if p.strip()] if ports else []
            if str(target_port) not in selected:
                selected.append(str(target_port))
            ports = ",".join(selected)
        top_ports = config.get("top_ports", 100)
        if ports:
            command.extend(["-p", str(ports)])
        elif top_ports:
            command.extend(["-top-ports", str(top_ports)])

        # Exclude CDN ranges if configured
        if config.get("exclude_cdn", True):
            command.append("-exclude-cdn")

        # Input target(s)
        if kwargs.get("from_file"):
            command.extend(["-list", kwargs["from_file"]])
        else:
            command.extend(["-host", host])

        return command

    def parse_output(self, output: str) -> Dict[str, Any]:
        """Parse naabu JSONL output"""
        results = {
            "hosts": {},
            "open_ports": []
        }

        for line in output.strip().splitlines():
            if not line:
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            host = data.get("host") or data.get("ip")
            port = data.get("port")
            protocol = data.get("proto") or data.get("protocol")

            if host and port:
                entry = {"host": host, "port": port, "protocol": protocol}
                results["open_ports"].append(entry)

                host_ports = results["hosts"].setdefault(host, [])
                host_ports.append(port)

        return results
