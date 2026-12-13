"""
Hermetic tests for ZapAdapter.run_scan — progress callbacks + active on/off.
No network / no ZAP daemon: the HTTP layer (_get) is stubbed.
"""
import pytest

from app.services.zap_adapter import ZapAdapter, host_in_zap_sites, _norm_authority


def _make_adapter(ascan_steps=(0, 50, 100), spider_steps=(0, 100), urls=3,
                  sites=("http://t",)):
    """Build an adapter whose _get() simulates a ZAP daemon.
    `sites` is what core/view/sites returns — set it empty to simulate ZAP spidering
    without persisting (the corrupt-session / unreachable case)."""
    a = ZapAdapter()
    state = {"spider": list(spider_steps), "ascan": list(ascan_steps)}

    def fake_get(endpoint, params=None, timeout=30):
        if endpoint == "spider/action/scan":
            return {"scan": "0"}
        if endpoint == "spider/view/status":
            v = state["spider"][0]
            if len(state["spider"]) > 1:
                state["spider"].pop(0)
            return {"status": str(v)}
        if endpoint == "core/view/sites":
            return {"sites": list(sites)}
        if endpoint == "spider/view/results":
            return {"results": [{"url": f"u{i}"} for i in range(urls)]}
        if endpoint == "ascan/action/scan":
            return {"scan": "1"}
        if endpoint == "ascan/view/status":
            v = state["ascan"][0]
            if len(state["ascan"]) > 1:
                state["ascan"].pop(0)
            return {"status": str(v)}
        if endpoint == "core/view/alerts":
            return {"alerts": [{"name": "X-Content-Type-Options missing", "risk": "Low",
                                "confidence": "Medium", "url": "http://t/", "param": "",
                                "evidence": "", "cweid": "693", "wascid": "15"}]}
        raise AssertionError(f"unexpected endpoint {endpoint}")

    a._get = fake_get
    return a


def test_active_scan_reports_both_phases_and_findings():
    a = _make_adapter()
    seen = []
    findings = a.run_scan("http://t/", on_progress=lambda ph, pct, ex: seen.append((ph, pct)),
                          active=True, poll_interval=0)
    phases = [p for p, _ in seen]
    assert "spider" in phases
    assert "active_scan" in phases          # active scan ran
    assert "analyzing" in phases
    assert ("active_scan", 100) in seen     # reached completion
    assert len(findings) == 1 and findings[0]["name"].startswith("X-Content-Type")


def test_passive_skips_active_scan():
    a = _make_adapter()
    seen = []
    a.run_scan("http://t/", on_progress=lambda ph, pct, ex: seen.append((ph, pct)),
               active=False, poll_interval=0)
    phases = {p for p, _ in seen}
    assert "spider" in phases
    assert "active_scan" not in phases      # passive = no intrusive active scan
    assert "analyzing" in phases


def test_progress_percent_is_monotonic_and_reports_url_count():
    a = _make_adapter(ascan_steps=(0, 25, 75, 100))
    pcts, urls_seen = [], []
    a.run_scan("http://t/", active=True, poll_interval=0,
               on_progress=lambda ph, pct, ex: (pcts.append((ph, pct)),
                                                 urls_seen.append(ex.get("urls"))))
    ascan = [pct for ph, pct in pcts if ph == "active_scan"]
    assert ascan == sorted(ascan)           # non-decreasing
    assert 3 in [u for u in urls_seen if u is not None]   # spider reported URL count


def test_run_full_scan_backcompat():
    a = _make_adapter()
    findings = a.run_scan.__self__ and a.run_full_scan("http://t/")
    assert isinstance(findings, list) and len(findings) == 1


def test_get_alerts_pages_through_large_result_set():
    """A big scan's alerts must be fetched PAGED, not in one giant (timing-out) response."""
    a = ZapAdapter()
    calls = []

    def fake_get(endpoint, params=None, timeout=30):
        assert endpoint == "core/view/alerts"
        start, count = params["start"], params["count"]
        calls.append((start, count))
        total = 1250  # spans 3 pages at count=500
        end = min(start + count, total)
        return {"alerts": [{"name": f"a{i}"} for i in range(start, end)]}

    a._get = fake_get
    alerts = a.get_alerts("http://t/", page=500)
    assert len(alerts) == 1250                      # every page collected
    assert calls == [(0, 500), (500, 500), (1000, 500)]  # paged, then stopped


def test_host_in_zap_sites_matches_default_ports_and_scheme():
    sites = ["http://demo.testfire.net", "http://localhost:3000", "https://localhost"]
    assert host_in_zap_sites(sites, "http://demo.testfire.net/")       # trailing slash ok
    assert host_in_zap_sites(sites, "http://demo.testfire.net:80/x")   # explicit default port ok
    assert host_in_zap_sites(sites, "http://localhost:3000")           # host:port match
    assert host_in_zap_sites(sites, "https://localhost/")              # https default 443
    assert not host_in_zap_sites(sites, "http://zero.webappsecurity.com/")  # absent host
    assert not host_in_zap_sites([], "http://anything/")               # empty tree
    assert _norm_authority("http://H.Example.COM/") == "h.example.com:80"   # lowercased


def test_run_scan_raises_clearly_when_host_not_persisted():
    """The real-world bug: ZAP spider 'finds' seed URLs but persists NOTHING (corrupt
    session DB), so the host never enters the Sites tree. The old code proceeded to the
    active scan and died with a cryptic 400 URL_NOT_FOUND. Now it must fail loudly with
    the real cause BEFORE the active scan."""
    a = _make_adapter(urls=3, sites=())   # spider found 3 URLs, but Sites tree is empty
    seen = []
    with pytest.raises(RuntimeError) as ei:
        a.run_scan("http://zero.webappsecurity.com/", active=True, poll_interval=0,
                   on_progress=lambda ph, pct, ex: seen.append((ph, pct)))
    msg = str(ei.value)
    assert "0 persisted messages" in msg
    assert "RowInputBinary" in msg          # points the operator at the real log signal
    assert ("active_scan", 0) not in seen    # never started the active scan


def test_run_scan_proceeds_when_host_is_persisted():
    """Guard must NOT block the normal case where ZAP did record the target."""
    a = _make_adapter(sites=("http://zero.webappsecurity.com",))
    findings = a.run_scan("http://zero.webappsecurity.com/", active=True, poll_interval=0)
    assert isinstance(findings, list) and len(findings) == 1


def test_get_alerts_retries_transient_timeout():
    """A completed scan must not be lost to a transient ZAP read-timeout."""
    import requests
    a = ZapAdapter()
    attempts = {"n": 0}

    def flaky_get(endpoint, params=None, timeout=30):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise requests.exceptions.ReadTimeout("ZAP busy")
        return {"alerts": [{"name": "late"}]}

    a._get = flaky_get
    # monkeypatch sleep so the test is instant
    import app.services.zap_adapter as za
    orig_sleep = za.time.sleep
    za.time.sleep = lambda *_: None
    try:
        alerts = a.get_alerts("http://t/", retries=3)
    finally:
        za.time.sleep = orig_sleep
    assert len(alerts) == 1 and attempts["n"] == 3  # retried, then succeeded
