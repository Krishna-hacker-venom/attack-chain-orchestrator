"""
Evidence-capture tests (Step 1 of the #1/#4/#5 fix) — hermetic, local stub server.

Locks in the guarantees that make captured evidence trustworthy AND safe:
  - the EXACT response is captured (status, snippet, SHA-256 of the full body)
  - secrets (Authorization / Cookie / Set-Cookie / X-Intigriti …) are NEVER stored,
    in the request headers, the response headers, or the repro curl
"""
import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from app.services.evidence import (capture_http, to_curl, _redact_headers,
                                    to_evidence_kwargs, summarize_evidence)

_BODY = "<html>hello aco-evidence reflected: aco-probe-123</html>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=supersecret; HttpOnly")
        self.send_header("X-Powered-By", "Express")
        self.end_headers()
        self.wfile.write(_BODY.encode())


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def test_redact_headers_hides_secrets_keeps_benign():
    h = {"Authorization": "Bearer abc", "Cookie": "s=1", "X-Intigriti": "krishna",
         "X-Api-Token": "t", "User-Agent": "aco", "Accept": "*/*"}
    r = _redact_headers(h)
    assert r["Authorization"] == "<redacted>"
    assert r["Cookie"] == "<redacted>"
    assert r["X-Intigriti"] == "<redacted>"
    assert r["X-Api-Token"] == "<redacted>"
    assert r["User-Agent"] == "aco"          # benign kept verbatim
    assert r["Accept"] == "*/*"


def test_capture_records_exact_response_and_hash():
    srv, port = _serve()
    try:
        url = f"http://127.0.0.1:{port}/page"
        ev, resp = capture_http(url, headers={"Authorization": "Bearer secret",
                                              "User-Agent": "aco"})
        assert resp is not None and ev["resp_status"] == 200
        assert "aco-probe-123" in ev["resp_snippet"]          # exact response captured
        assert ev["resp_sha256"] == hashlib.sha256(_BODY.encode()).hexdigest()
    finally:
        srv.shutdown()


def test_capture_never_stores_secrets():
    srv, port = _serve()
    try:
        url = f"http://127.0.0.1:{port}/x"
        ev, _ = capture_http(url, headers={"Authorization": "Bearer secret",
                                          "Cookie": "session=hunter2"})
        req = json.loads(ev["req_headers"])
        assert req["Authorization"] == "<redacted>" and req["Cookie"] == "<redacted>"
        # Response Set-Cookie must be redacted too, and the raw secret absent entirely.
        assert "supersecret" not in (ev["resp_headers"] or "")
        assert "hunter2" not in (ev["req_headers"] or "")
    finally:
        srv.shutdown()


def test_to_curl_is_reproducible_and_redacted():
    ev = {"method": "GET", "url": "http://t/x?q=1",
          "req_headers": json.dumps({"Authorization": "<redacted>", "User-Agent": "aco"})}
    cmd = to_curl(ev)
    assert cmd.startswith("curl -s -i")
    assert "'http://t/x?q=1'" in cmd
    assert "Authorization: <redacted>" in cmd and "Bearer" not in cmd


def test_capture_on_bad_host_returns_error_not_raise():
    ev, resp = capture_http("http://127.0.0.1:1/definitely-down")
    assert resp is None and "failed" in (ev.get("note") or "").lower()


def test_to_evidence_kwargs_maps_onto_shared_table():
    ev = {"method": "GET", "url": "http://t/x", "resp_status": 200,
          "resp_sha256": "deadbeef", "resp_snippet": "hi"}
    kw = to_evidence_kwargs(ev, target="http://t", finding_id=7, source_tool="validator")
    # Keys must match models.artifacts.Evidence columns exactly.
    assert set(kw) == {"evidence_id", "target", "finding_id", "chain_id",
                       "source_tool", "sha256", "content"}
    assert kw["sha256"] == "deadbeef" and kw["finding_id"] == 7
    assert json.loads(kw["content"])["resp_status"] == 200   # full req/resp preserved


def test_summarize_evidence_roundtrip():
    ev = {"method": "GET", "url": "http://t/x?id=1", "resp_status": 200,
          "resp_sha256": "abc123", "resp_snippet": "<html>hi</html>",
          "req_headers": json.dumps({"User-Agent": "aco"}), "note": "VALIDATED: header missing"}
    s = summarize_evidence(json.dumps(ev))
    assert s["status"] == 200 and s["sha256"] == "abc123"
    assert "curl" in s["curl"] and "http://t/x?id=1" in s["curl"]
    assert s["note"].startswith("VALIDATED")


def test_summarize_evidence_bad_input_is_none():
    assert summarize_evidence("not json") is None
    assert summarize_evidence("") is None
