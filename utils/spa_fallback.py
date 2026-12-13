"""Check whether a scanner hit is the same page as a nonexistent SPA route."""

import hashlib
import re
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


_PATH = re.compile(r"(?<![A-Za-z0-9:/])(/[A-Za-z0-9._~!$&*+,;=:@%/-]+)")
_URL = re.compile(r"https?://[^\s`\"'<>()]+")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class SPAFallbackVerifier:
    """Use bounded, same-origin GETs to identify path hits served by an SPA shell."""

    def __init__(self, timeout=4, max_bytes=65536):
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._opener = build_opener(_NoRedirect)
        self._controls = {}

    @staticmethod
    def path_from_evidence(evidence, target=None):
        evidence = evidence or ""
        target_url = urlsplit(target) if target else None
        for url in _URL.findall(evidence):
            parsed = urlsplit(url.rstrip(".,;"))
            if target_url and (parsed.scheme, parsed.netloc) == (target_url.scheme, target_url.netloc):
                return parsed.path or "/"
        match = _PATH.search(evidence)
        if match:
            return match.group(1).rstrip(".,;:")
        if re.fullmatch(r"[A-Za-z0-9._/-]+", evidence.strip()):
            return "/" + evidence.strip().lstrip("/")
        return None

    def _response(self, url):
        request = Request(url, headers={"User-Agent": "Level52-SPA-Check/1.0", "Accept": "text/html, */*"})
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except HTTPError as error:
            response = error
        except (URLError, TimeoutError, OSError):
            return None

        try:
            with response:
                body = response.read(self.max_bytes + 1)
                if len(body) > self.max_bytes:
                    return None
                return {
                    "status": response.status,
                    "content_type": response.headers.get_content_type(),
                    "size": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
        except (URLError, TimeoutError, OSError):
            return None

    def compare(self, target, path):
        """Return comparison details, or None when the response cannot be checked."""
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
            return None
        if not path or not path.startswith("/") or path.startswith("//"):
            return None

        origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
        prefix = parsed.path.rstrip("/")
        control_key = (origin, prefix)
        if control_key not in self._controls:
            control_path = prefix + "/__level52_missing_" + uuid.uuid4().hex
            self._controls[control_key] = self._response(origin + control_path)
        control = self._controls[control_key]
        if not control or control["status"] != 200 or control["content_type"] != "text/html":
            return None

        candidate = self._response(origin + path)
        if not candidate:
            return None
        return {
            "path": path,
            "matches_fallback": candidate == control,
            "control": control,
            "candidate": candidate,
        }
