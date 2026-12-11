"""
Rate-limit-bypass DETECTION test (hermetic — a local mock app, no real target).

Verifies the bounded test: it detects a limit, flags a vector as BYPASSABLE only
when a forged-client request succeeds while a clean control is still blocked, and
aborts when the source is already edge-banned (instead of trying to evade it).
"""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.services.waf import rate_limit_bypass_test


def _serve(handler) -> tuple:
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_xff_bypass_detected_others_hold():
    """App buckets its limit by X-Forwarded-For (classic bypassable design): the
    XFF vectors must read BYPASSABLE; headers the app ignores must read as holding."""
    counts, limit = {}, 5

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            xff = self.headers.get("X-Forwarded-For")
            client = xff.split(",")[0].strip() if xff else "REAL"
            counts[client] = counts.get(client, 0) + 1
            self.send_response(429 if counts[client] > limit else 200)
            self.end_headers(); self.wfile.write(b".")

    srv, port = _serve(H)
    try:
        res = rate_limit_bypass_test(f"http://127.0.0.1:{port}/api", budget=40, burst=10)
    finally:
        srv.shutdown()

    assert res["rate_limited"] is True
    assert res["bypassable"] is True
    assert "X-Forwarded-For" in res["bypassable_via"]
    # A header the app does not trust must not be reported as a bypass.
    assert "X-Real-IP" not in res["bypassable_via"]
    assert any(v.get("result") == "blocked (holds)" for v in res["vectors"])


def test_edge_ban_aborts_without_evasion():
    """If the very first clean request is blocked, the source IP is edge-banned:
    the test must abort rather than try to evade the ban."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(403); self.end_headers(); self.wfile.write(b"banned")

    srv, port = _serve(H)
    try:
        res = rate_limit_bypass_test(f"http://127.0.0.1:{port}/", budget=40)
    finally:
        srv.shutdown()

    assert res.get("aborted") is True
    assert res.get("bypassable") is None
    assert res["requests_sent"] == 1          # stopped after the first clean probe


def test_no_limit_reports_nothing_to_bypass():
    """An endpoint with no throttle yields rate_limited=False, not a false bypass."""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

    srv, port = _serve(H)
    try:
        res = rate_limit_bypass_test(f"http://127.0.0.1:{port}/", budget=20, burst=10)
    finally:
        srv.shutdown()

    assert res["rate_limited"] is False
    assert res["bypassable"] is None


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
