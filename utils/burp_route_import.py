"""Import only scoped route summaries from a redacted Burp MCP history report."""

import json
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


_STATIC_SUFFIXES = (
    ".avif", ".css", ".gif", ".ico", ".jpeg", ".jpg", ".js",
    ".map", ".png", ".svg", ".webp", ".woff", ".woff2",
)


def _origin(url):
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Burp routes require an HTTP or HTTPS target without credentials")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname.lower(), port


def load_burp_routes(report_path, target, max_bytes=1_000_000, max_entries=1000, max_urls=200):
    """Return scoped GET URLs and counts; never import raw requests or responses."""
    path = Path(report_path)
    if path.stat().st_size > max_bytes:
        raise ValueError("Burp route report is too large")
    report = json.loads(path.read_text())
    if report.get("source") != "burp-proxy-http-history":
        raise ValueError("Expected a redacted Burp route report")
    entries = report.get("entries")
    if not isinstance(entries, list) or len(entries) > max_entries:
        raise ValueError("Burp route report has too many or malformed entries")

    target_origin = _origin(target)
    if not any(_origin(allowed) == target_origin for allowed in report.get("allowed_origins", [])):
        raise ValueError("Burp route report does not include the workflow target origin")

    urls = []
    seen = set()
    skipped = {"out_of_scope": 0, "non_get": 0, "status": 0, "static": 0, "template": 0, "invalid": 0}
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("route"), str):
            skipped["invalid"] += 1
            continue
        if entry.get("method") != "GET":
            skipped["non_get"] += 1
            continue
        status = entry.get("status")
        if not isinstance(status, int) or status < 200 or status >= 400:
            skipped["status"] += 1
            continue
        route = entry["route"]
        try:
            if _origin(route) != target_origin:
                skipped["out_of_scope"] += 1
                continue
            parsed = urlsplit(route)
        except ValueError:
            skipped["invalid"] += 1
            continue
        route_path = parsed.path or "/"
        if len(route) > 2048 or not route_path.startswith("/"):
            skipped["invalid"] += 1
            continue
        if "{" in route_path or "}" in route_path:
            skipped["template"] += 1
            continue
        content_type = (entry.get("content_type") or "").lower()
        if "/assets/" in route_path or "/static/" in route_path or content_type.startswith(("image/", "font/")) or content_type in {
            "application/javascript", "text/javascript", "text/css", "application/octet-stream"
        } or route_path.lower().endswith(_STATIC_SUFFIXES):
            skipped["static"] += 1
            continue
        url = urlunsplit((parsed.scheme, parsed.netloc, route_path, "", ""))
        if url not in seen:
            seen.add(url)
            urls.append(url)
            if len(urls) >= max_urls:
                break

    return {"urls": urls, "imported": len(urls), "skipped": skipped, "source": str(path)}
