"""A scanner hit must differ from a nonexistent SPA route before it is trusted."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from core.analyst_agent import AnalystAgent
from core.memory import PentestMemory
from utils.spa_fallback import SPAFallbackVerifier


@pytest.fixture()
def spa_server():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            if self.path == "/.real.txt":
                body, content_type, status = b"distinct file", "text/plain", 200
            elif self.path == "/.redirect":
                self.send_response(302)
                self.send_header("Location", "/off-scope")
                self.end_headers()
                return
            else:
                body, content_type, status = b"<html>app shell</html>", "text/html", 200
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def test_same_origin_path_extraction():
    target = "http://example.test:3000"
    assert SPAFallbackVerifier.path_from_evidence("+ /.htpasswd: Contains auth", target) == "/.htpasswd"
    assert SPAFallbackVerifier.path_from_evidence("http://example.test:3000/file.html", target) == "/file.html"
    assert SPAFallbackVerifier.path_from_evidence("file.html", target) == "/file.html"
    assert SPAFallbackVerifier.path_from_evidence("http://other.test/file.html", target) is None


def test_spa_control_matches_shell_but_not_distinct_file_or_redirect(spa_server):
    target, requests = spa_server
    verifier = SPAFallbackVerifier()
    assert verifier.compare(target, "/.htpasswd")["matches_fallback"] is True
    assert verifier.compare(target, "/.real.txt")["matches_fallback"] is False
    assert verifier.compare(target, "/.redirect")["matches_fallback"] is False
    assert len([path for path in requests if path.startswith("/__level52_missing_")]) == 1
    assert "/off-scope" not in requests
    assert verifier.compare(target, "//other.test/path") is None


@pytest.mark.asyncio
async def test_analyst_marks_nikto_spa_hit_false_positive(spa_server):
    target, _ = spa_server
    agent = AnalystAgent(config={}, llm_client=None, memory=PentestMemory(target=target))

    async def fixed_think(*args):
        return {
            "response": """### FINDING: Credential file exposed
SEVERITY: High
EVIDENCE: `/.htpasswd: Contains authorization information.`
DESCRIPTION: Credential disclosure.
CVSS: 7.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
""",
            "reasoning": "test",
        }

    agent.think = fixed_think
    result = await agent.interpret_output(
        tool="nikto", target=target, command="nikto", output="+ [002739] /.htpasswd: Contains authorization information."
    )
    assert result["findings"] == []
    finding = agent.memory.findings[0]
    assert finding.false_positive is True
    assert finding.metadata["verification_status"] == "spa_fallback_match"
    assert finding.title == "SPA fallback response at /.htpasswd"
    assert finding.metadata["response_comparison"]["candidate"] == finding.metadata["response_comparison"]["control"]
    assert agent.memory.get_findings_summary()["info"] == 0
