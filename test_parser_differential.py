"""
Parser-differential / rule-gap DETECTION tests (hermetic mock, no real target).

The mock models a WAF that: inspects only the FIRST occurrence of a parameter
(so HPP with the probe last slips past), is scoped off by X-HTTP-Method-Override,
and stops inspecting values longer than ~10 KB. The probe must therefore be
reported as bypassable via HPP-last, method-override, and the size cutoff — but
NOT via HPP-first (that one is still inspected).
"""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

import pytest

from app.services.waf import parser_differential_probe

SIG = "OR '1'='1"
CUTOFF = 10000


def _serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


class GappyWAF(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        if self.headers.get("X-HTTP-Method-Override"):      # method-scoped rule off
            return self._reply(200)
        q = parse_qs(urlparse(self.path).query, keep_blank_values=True).get("q", [])
        inspected = q[0] if q else ""                        # first occurrence only (HPP gap)
        if len(inspected) > CUTOFF:                          # inspection size cutoff
            return self._reply(200)
        return self._reply(403 if SIG in inspected else 200)

    def _reply(self, code):
        self.send_response(code); self.end_headers(); self.wfile.write(b".")


def test_rule_gaps_detected():
    srv, port = _serve(GappyWAF)
    try:
        out = parser_differential_probe(f"http://127.0.0.1:{port}/app")
    finally:
        srv.shutdown()

    assert out["baseline"]["blocked"] is True
    joined = " | ".join(out["findings"])
    assert "HPP (probe in last position)" in joined
    assert "X-HTTP-Method-Override" in joined
    assert "inspection-size cutoff" in joined
    # HPP-first stays inspected -> must NOT be flagged as a gap.
    assert "HPP (probe in first position)" not in joined


def test_no_gap_when_probe_not_blocked():
    class OpenWAF(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b".")

    srv, port = _serve(OpenWAF)
    try:
        out = parser_differential_probe(f"http://127.0.0.1:{port}/app")
    finally:
        srv.shutdown()

    assert out["baseline"]["blocked"] is False
    assert out["findings"] == []
    assert "N/A" in out["note"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
