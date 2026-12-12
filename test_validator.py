"""
Non-destructive validator tests (Step 2 of the #1/#4/#5 fix) — hermetic stub server.

Proves the false-positive logic is GROUNDED and SAFE:
  - a missing security header still missing -> VALIDATED (with evidence)
  - that header now present              -> REJECTED (false positive)
  - an info-disclosure header present    -> VALIDATED
  - a parameter that reflects our marker -> VALIDATED (reflection, medium)
  - an un-checkable finding class        -> UNVERIFIED (never wrongly rejected)
Every validated/rejected verdict carries captured evidence (reproducibility).
"""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from app.services.validator import validate_finding
from app.services import validator as _v


@pytest.fixture(autouse=True)
def _clear_baseline():
    _v._baseline_cache.clear()
    yield
    _v._baseline_cache.clear()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        headers = {"Content-Type": "text/html"}
        body = "<html>ok</html>"
        if path == "/withcsp":
            headers["Content-Security-Policy"] = "default-src 'self'"
        elif path == "/weakcsp":
            headers["Content-Security-Policy"] = "script-src 'unsafe-inline' *"
        elif path == "/leak":
            headers["Server"] = "Apache/2.4.49"
        elif path == "/reflect":
            q = (qs.get("q") or [""])[0]
            body = f"<html>search: {q}</html>"   # reflects unencoded
        elif path == "/cors":
            origin = self.headers.get("Origin")
            if origin:                            # reflect arbitrary Origin
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
        elif path == "/dir":
            body = "<html><head><title>Index of /uploads</title></head><body>Index of /</body></html>"
        elif path == "/missing.bak":
            self.send_response(404); self.end_headers(); self.wfile.write(b"nope"); return
        elif path == "/real.bak":
            headers = {"Content-Type": "application/octet-stream"}; body = "REALBINARYBACKUP"
        # every other path (incl. the random baseline probe and /backup.tar) -> the
        # same "<html>ok</html>" catch-all, exactly like a SPA fallback.
        self.send_response(200)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_missing_header_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Content Security Policy (CSP) Header Not Set",
                             url=f"http://127.0.0.1:{port}/nocsp")
        assert v["verdict"] == "VALIDATED" and v["confidence"] == "high"
        assert v["evidence"] and v["evidence"]["resp_status"] == 200   # proof attached
    finally:
        srv.shutdown()


def test_header_now_present_is_false_positive():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Content Security Policy (CSP) Header Not Set",
                             url=f"http://127.0.0.1:{port}/withcsp")
        assert v["verdict"] == "REJECTED" and v["confidence"] == "false-positive"
    finally:
        srv.shutdown()


def test_info_disclosure_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Server Leaks Version Information via Server HTTP Header",
                             url=f"http://127.0.0.1:{port}/leak")
        assert v["verdict"] == "VALIDATED" and "Apache" in v["reason"]
    finally:
        srv.shutdown()


def test_reflection_validated_medium():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Cross Site Scripting (Reflected)",
                             url=f"http://127.0.0.1:{port}/reflect", param="q")
        assert v["verdict"] == "VALIDATED" and v["confidence"] == "medium"
    finally:
        srv.shutdown()


def test_cors_reflects_origin_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Cross-Domain Misconfiguration (CORS)",
                             url=f"http://127.0.0.1:{port}/cors")
        assert v["verdict"] == "VALIDATED" and v["confidence"] == "high"  # reflects + credentials
        assert "Origin" in v["reason"]
    finally:
        srv.shutdown()


def test_cors_absent_is_false_positive():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Cross-Domain Misconfiguration",
                             url=f"http://127.0.0.1:{port}/ok")
        assert v["verdict"] == "REJECTED"
    finally:
        srv.shutdown()


def test_weak_csp_unsafe_inline_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="CSP: script-src unsafe-inline",
                             url=f"http://127.0.0.1:{port}/weakcsp")
        assert v["verdict"] == "VALIDATED" and v["check"] == "csp:unsafe-inline"
    finally:
        srv.shutdown()


def test_directory_listing_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Directory Browsing",
                             url=f"http://127.0.0.1:{port}/dir")
        assert v["verdict"] == "VALIDATED" and v["check"] == "dir-listing"
    finally:
        srv.shutdown()


def test_spa_catch_all_backup_file_rejected():
    """The #1 false-positive killer: a backup file that is really just the 200
    catch-all must be REJECTED, not reported as an exposed file."""
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="Potentially interesting backup/cert file found",
                             url=f"http://127.0.0.1:{port}/backup.tar")
        assert v["verdict"] == "REJECTED" and v["check"] == "resource:catch-all"
    finally:
        srv.shutdown()


def test_real_backup_file_validated():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="backup file found",
                             url=f"http://127.0.0.1:{port}/real.bak")
        assert v["verdict"] == "VALIDATED" and v["check"] == "resource"
    finally:
        srv.shutdown()


def test_missing_file_404_rejected():
    srv, port = _serve()
    try:
        v = validate_finding(alert_name="backup file found",
                             url=f"http://127.0.0.1:{port}/missing.bak")
        assert v["verdict"] == "REJECTED"
    finally:
        srv.shutdown()


def test_uncheckable_class_is_unverified_not_rejected():
    # A class we can't deterministically re-check must NEVER be auto-rejected.
    v = validate_finding(alert_name="Potential SQL Injection (needs manual analysis)",
                         url="http://127.0.0.1:9/x")
    assert v["verdict"] == "UNVERIFIED"


def test_no_url_is_unverified():
    v = validate_finding(alert_name="anything", url="")
    assert v["verdict"] == "UNVERIFIED"
