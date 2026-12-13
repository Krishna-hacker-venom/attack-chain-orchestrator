"""
Gap 1 — WAF/IP-block detection wired into the normal report flow.

A scan run from behind a WAF that blocks every request (like UniShield 360 on
coregenix.in) must not produce a thin/empty report that looks like a clean bill of
health. The report has to say, up front, that the results are unreliable/incomplete.
These lock the pure classification + rendering so the banner can never silently
regress.
"""
from app.services.report_generator import (
    waf_block_level, render_waf_block_md, render_markdown, render_sarif,
    build_report_data,
)

# detect_protection() shapes ---------------------------------------------------
IP_BLOCKED = {"target": "https://x/", "protected": True, "detected": ["UniShield 360"],
              "canary_reacted": False, "reacted_via": None, "ip_blocked": True,
              "clean_status": 403, "note": "..."}
FILTERED = {"target": "https://x/", "protected": True, "detected": ["Cloudflare"],
            "canary_reacted": True, "reacted_via": "query", "ip_blocked": False,
            "clean_status": 200, "note": "..."}
CLEAN = {"target": "https://x/", "protected": False, "detected": [],
         "canary_reacted": False, "reacted_via": None, "ip_blocked": False,
         "clean_status": 200, "note": "..."}
ERRORED = {"target": "https://x/", "protected": None, "error": "request failed: boom"}


def test_level_classification():
    assert waf_block_level(IP_BLOCKED) == "ip_blocked"
    assert waf_block_level(FILTERED) == "filtered"
    assert waf_block_level(CLEAN) is None
    assert waf_block_level(ERRORED) is None
    assert waf_block_level(None) is None
    assert waf_block_level({}) is None


def test_protected_header_signal_without_canary_is_not_a_block():
    # Named by a header signature but the benign canary was NOT blocked -> the app is
    # reachable; don't cry "incomplete" over a mere CDN fingerprint.
    sig_only = {**CLEAN, "protected": True, "detected": ["Cloudflare"]}
    assert waf_block_level(sig_only) is None


def test_ip_blocked_banner_is_loud_and_actionable():
    md = render_waf_block_md(IP_BLOCKED)
    assert "🔴" in md and "UNRELIABLE" in md
    assert "UniShield 360" in md
    assert "403" in md
    assert "allowlist" in md.lower()
    # the crucial anti-false-negative sentence
    assert "not" in md.lower() and "secure" in md.lower()


def test_filtered_banner_warns_incomplete():
    md = render_waf_block_md(FILTERED)
    assert "🟠" in md and "INCOMPLETE" in md
    assert "Cloudflare" in md
    assert "query" in md  # reacted_via surfaced


def test_no_banner_when_clean_or_no_data():
    assert render_waf_block_md(CLEAN) == ""
    assert render_waf_block_md(ERRORED) == ""
    assert render_waf_block_md(None) == ""


def _skeleton():
    return build_report_data("https://x/", [], [], {}, [])


def test_markdown_banner_precedes_executive_summary():
    data = _skeleton()
    data["waf_block"] = IP_BLOCKED
    md = render_markdown(data)
    assert "SCAN RESULTS UNRELIABLE" in md
    # banner must come BEFORE section 1 so nobody misses it
    assert md.index("UNRELIABLE") < md.index("## 1. Executive Summary")


def test_markdown_no_banner_when_not_blocked():
    data = _skeleton()
    data["waf_block"] = CLEAN
    assert "UNRELIABLE" not in render_markdown(data)
    # and absent key is fine too (back-compat with callers that never set it)
    assert "UNRELIABLE" not in render_markdown(_skeleton())


def test_sarif_emits_waf_block_result():
    data = _skeleton()
    data["waf_block"] = IP_BLOCKED
    sarif = render_sarif(data)
    results = sarif["runs"][0]["results"]
    wb = [r for r in results if r["ruleId"] == "waf-block"]
    assert len(wb) == 1
    assert wb[0]["level"] == "error"
    assert wb[0]["properties"]["waf_block"] == "ip_blocked"

    # filtered -> warning, not error
    data["waf_block"] = FILTERED
    wb2 = [r for r in render_sarif(data)["runs"][0]["results"] if r["ruleId"] == "waf-block"]
    assert wb2 and wb2[0]["level"] == "warning"

    # clean -> no waf-block result at all
    data["waf_block"] = CLEAN
    assert not [r for r in render_sarif(data)["runs"][0]["results"] if r["ruleId"] == "waf-block"]
