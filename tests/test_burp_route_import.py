"""Only scoped, actionable route summaries may enter Level52's URL context."""

import json

import pytest

from utils.burp_route_import import load_burp_routes


def _report(entries):
    return {
        "source": "burp-proxy-http-history",
        "allowed_origins": ["http://shop.example.test:3000"],
        "entries": entries,
    }


def test_imports_scoped_get_routes_without_queries_or_static_assets(tmp_path):
    origin = "http://shop.example.test:3000"
    entries = [
        {"method": "GET", "route": origin + "/rest/products/search?q=secret", "status": 200, "content_type": "application/json"},
        {"method": "GET", "route": origin + "/rest/products/search", "status": 304, "content_type": None},
        {"method": "GET", "route": origin + "/api/Challenges/", "status": 200, "content_type": "application/json"},
        {"method": "GET", "route": origin + "/assets/logo.png", "status": 200, "content_type": "image/png"},
        {"method": "GET", "route": origin + "/assets/i18n/en.json", "status": 200, "content_type": "application/json"},
        {"method": "GET", "route": origin + "/rest/admin/{id}", "status": 200, "content_type": "application/json"},
        {"method": "POST", "route": origin + "/api/Orders", "status": 200, "content_type": "application/json"},
        {"method": "GET", "route": origin + "/missing", "status": 404, "content_type": "text/html"},
        {"method": "GET", "route": "http://other.example.test/private", "status": 200, "content_type": "text/html"},
    ]
    path = tmp_path / "routes.json"
    path.write_text(json.dumps(_report(entries)))

    result = load_burp_routes(path, origin + "/#/score-board")

    assert result["urls"] == [origin + "/rest/products/search", origin + "/api/Challenges/"]
    assert result["imported"] == 2
    assert result["skipped"] == {
        "out_of_scope": 1, "non_get": 1, "status": 1, "static": 2, "template": 1, "invalid": 0,
    }


def test_rejects_raw_history_and_wrong_target(tmp_path):
    path = tmp_path / "routes.json"
    path.write_text(json.dumps({"source": "raw-burp-history", "entries": []}))
    with pytest.raises(ValueError, match="redacted"):
        load_burp_routes(path, "http://shop.example.test:3000")

    path.write_text(json.dumps(_report([])))
    with pytest.raises(ValueError, match="target origin"):
        load_burp_routes(path, "http://other.example.test:3000")


def test_rejects_oversized_report(tmp_path):
    path = tmp_path / "routes.json"
    path.write_text(" " * 101)
    with pytest.raises(ValueError, match="too large"):
        load_burp_routes(path, "http://shop.example.test:3000", max_bytes=100)


def test_workflow_receives_imported_routes_before_running(tmp_path, monkeypatch):
    from cli.commands import workflow as command
    from core.memory import PentestMemory

    origin = "http://shop.example.test:3000"
    path = tmp_path / "routes.json"
    path.write_text(json.dumps(_report([
        {"method": "GET", "route": origin + "/rest/products/search", "status": 200, "content_type": "application/json"}
    ])))
    received = {}

    class FakeEngine:
        def __init__(self, config, target, memory=None, source=None):
            self.memory = memory or PentestMemory(target)

        async def run_workflow(self, name):
            received["name"] = name
            received["urls"] = self.memory.context["urls"]
            received["metadata"] = self.memory.metadata["burp_route_import"]
            return {"status": "completed", "findings": 0, "session_id": self.memory.session_id}

    monkeypatch.setattr(command, "load_config", lambda _: {"workflows": {}})
    monkeypatch.setattr(command, "WorkflowEngine", FakeEngine)
    command._run_workflow("web", origin, tmp_path / "config.yaml", burp_routes=path)

    assert received["name"] == "web"
    assert received["urls"] == [origin + "/rest/products/search"]
    assert received["metadata"]["imported"] == 1
