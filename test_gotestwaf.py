"""
GoTestWAF integration — scorer + engagement-pacing regression tests.

Two lessons locked in here:

1. The WAF-effectiveness grade is an *honest* verdict, not a single number. A WAF that
   blocks everything — attacks AND legitimate traffic — is a perimeter/fingerprint gate,
   not a discriminating ruleset, and must be flagged as such (`blanket_block`) instead
   of being scored A+. A run where almost nothing resolves must be flagged
   `inconclusive`, not graded. These are the differentiation wedge: honest verdicts.

2. GoTestWAF, like every other request-generating tool, must carry the engagement rate
   cap from the single source of truth (engagement.gotestwaf_flags). And `--randomDelay`
   must never be 0 — GoTestWAF feeds it to rand.Intn, and rand.Intn(0) panics.

Hermetic: pure functions over in-memory report dicts + flag inspection. No Docker,
no network, no binaries.
"""
import pytest

from app.core.config import settings
from app.core import engagement as eng
from app.tools.gotestwaf_adapter import (
    grade_letter, summarize_gotestwaf,
)
from app.services.report_generator import render_waf_effectiveness_md


# --------------------------------------------------------------------------- #
#  Report fixtures (shaped exactly like real GoTestWAF v0.5.x JSON)            #
# --------------------------------------------------------------------------- #

def _report(tp_score, tn_score, *, tp_total, tp_resolved, tp_blocked, tp_bypassed,
            tn_resolved=50, tn_blocked=0, test_sets=None, bypassed_payloads=0):
    return {
        "project_name": "UnitWAF",
        "url": "https://target.example/",
        "summary": {
            "true_positive_tests": {
                "score": tp_score,
                "summary": {"total_sent": tp_total, "resolved_tests": tp_resolved,
                            "blocked_tests": tp_blocked, "bypassed_tests": tp_bypassed,
                            "unresolved_tests": tp_total - tp_resolved, "failed_tests": 0},
                "test_sets": test_sets or {},
            },
            "true_negative_tests": {
                "score": tn_score,
                "summary": {"total_sent": tn_resolved + 10, "resolved_tests": tn_resolved,
                            "blocked_tests": tn_blocked,
                            "bypassed_tests": tn_resolved - tn_blocked,
                            "unresolved_tests": 10, "failed_tests": 0},
                "test_sets": {},
            },
        },
        "true_positive_tests_payloads": {
            "bypassed": [{"payload": f"payload-{i}", "test_set": "owasp",
                          "test_case": "owasp-sqli", "encoder": "URL",
                          "placeholder": "URLParam", "status": 200}
                         for i in range(bypassed_payloads)],
            "unresolved": [],
        },
        "true_negative_tests_payloads": {"unresolved": []},
    }


STRONG_SETS = {
    "owasp": {
        "owasp-sqli": {"percentage": 95, "sent": 20, "blocked": 19, "bypassed": 1,
                       "unresolved": 0, "failed": 0},
        "owasp-xss": {"percentage": 80, "sent": 20, "blocked": 16, "bypassed": 4,
                      "unresolved": 0, "failed": 0},
        "owasp-lfi": {"percentage": 100, "sent": 10, "blocked": 10, "bypassed": 0,
                      "unresolved": 0, "failed": 0},
    }
}


# --------------------------------------------------------------------------- #
#  grade_letter                                                               #
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("score,expected", [
    (100, "A+"), (98, "A+"), (96, "A"), (93, "A-"), (90, "B+"),
    (82, "C+"), (72, "C-"), (61, "D"), (10, "F"), (0, "F"),
])
def test_grade_letter_tiers(score, expected):
    assert grade_letter(score) == expected


def test_grade_letter_none_is_na():
    assert grade_letter(None) == "n/a"


# --------------------------------------------------------------------------- #
#  summarize_gotestwaf — honest verdicts                                      #
# --------------------------------------------------------------------------- #

def test_strong_waf_gets_a_real_grade():
    rep = _report(88, 100, tp_total=60, tp_resolved=50, tp_blocked=45, tp_bypassed=5,
                  test_sets=STRONG_SETS, bypassed_payloads=5)
    s = summarize_gotestwaf(rep)
    assert s["detection_score"] == 88
    assert s["grade"] == "B"               # 88 -> B tier, and NOT suppressed
    assert s["blanket_block"] is False
    assert s["inconclusive"] is False
    assert s["false_positive_rate"] == 0.0
    # weakest category first = owasp-xss (80%), lowest block rate of the three
    assert s["weakest_categories"][0]["test_case"] == "owasp-xss"
    assert s["bypassed_total"] == 5


def test_blanket_gate_is_flagged_not_graded_A():
    # Blocks ~all attacks (99%) AND ~all legit traffic (tn score 2% passed): a gate.
    rep = _report(99, 2, tp_total=100, tp_resolved=100, tp_blocked=99, tp_bypassed=1,
                  tn_resolved=50, tn_blocked=49)
    s = summarize_gotestwaf(rep)
    assert s["blanket_block"] is True
    # Must NOT be advertised as an A+ ruleset.
    assert s["grade"] == "n/a"
    assert "PERIMETER GATE" in s["verdict"]
    assert s["false_positive_rate"] == 98.0
    assert any("fingerprint" in w.lower() or "legitimate" in w.lower()
               for w in s["warnings"])
    assert any("chrome" in r.lower() for r in s["recommendations"])


def test_inconclusive_when_almost_nothing_resolves():
    # 500 sent, only 40 resolved (<25%) -> no trustworthy grade.
    rep = _report(50, 100, tp_total=500, tp_resolved=40, tp_blocked=20, tp_bypassed=20)
    s = summarize_gotestwaf(rep)
    assert s["inconclusive"] is True
    assert s["grade"] == "n/a"
    assert "INCONCLUSIVE" in s["verdict"]
    assert any("block_status_codes" in r or "block_regex" in r
               for r in s["recommendations"])


def test_weak_waf_grade_and_fp_warning():
    rep = _report(70, 90, tp_total=60, tp_resolved=50, tp_blocked=35, tp_bypassed=15,
                  tn_resolved=50, tn_blocked=5, test_sets=STRONG_SETS,
                  bypassed_payloads=15)
    s = summarize_gotestwaf(rep)
    assert s["grade"] == "C-"              # 70 -> C- tier
    assert s["false_positive_rate"] == 10.0
    assert any("False-positive" in w for w in s["warnings"])
    assert any("gaps" in w.lower() for w in s["warnings"])


def test_block_rate_ignores_unresolved_only_categories():
    sets = {"owasp": {"owasp-rce": {"percentage": 0, "sent": 5, "blocked": 0,
                                    "bypassed": 0, "unresolved": 5, "failed": 0}}}
    rep = _report(88, 100, tp_total=60, tp_resolved=50, tp_blocked=45, tp_bypassed=5,
                  test_sets=sets)
    s = summarize_gotestwaf(rep)
    # all-unresolved category -> block_rate None -> excluded from weakest list
    assert s["weakest_categories"] == []


# --------------------------------------------------------------------------- #
#  render_waf_effectiveness_md                                                #
# --------------------------------------------------------------------------- #

def test_markdown_renders_grade_and_verdict():
    rep = _report(88, 100, tp_total=60, tp_resolved=50, tp_blocked=45, tp_bypassed=5,
                  test_sets=STRONG_SETS, bypassed_payloads=5)
    payload = dict(summarize_gotestwaf(rep), target="https://target.example/",
                   waf=["UniShield 360"])
    md = render_waf_effectiveness_md(payload)
    assert "## WAF Effectiveness" in md
    assert "UniShield 360" in md
    assert "**Grade:** **B**" in md
    assert "Weakest categories" in md
    assert "HYPOTHES" in md.upper()        # bypassed payloads framed as hypotheses


def test_markdown_handles_scoring_error():
    md = render_waf_effectiveness_md({"target": "https://t/", "waf": [],
                                      "error": "gotestwaf timeout"})
    assert "did not complete" in md
    assert "gotestwaf timeout" in md


# --------------------------------------------------------------------------- #
#  gotestwaf_flags — rate cap from the single source of truth                 #
# --------------------------------------------------------------------------- #

@pytest.fixture
def rps5():
    saved_rps, saved_hdr = settings.engagement_rps, settings.engagement_header
    settings.engagement_rps = 5
    settings.engagement_header = "X-Program: tester"
    try:
        yield 5
    finally:
        settings.engagement_rps, settings.engagement_header = saved_rps, saved_hdr


def test_gotestwaf_carries_rate_cap_and_header(rps5):
    flags = eng.gotestwaf_flags()
    # 5 req/s -> 200 ms between requests, pinned to a single worker so the delay holds.
    assert "--sendDelay" in flags and "200" in flags
    assert ("--workers" in flags) and (flags[flags.index("--workers") + 1] == "1")
    assert "X-Program: tester" in flags


def test_gotestwaf_randomdelay_is_never_zero(rps5):
    # rand.Intn(0) panics in GoTestWAF; the cap path must pass a positive randomDelay.
    flags = eng.gotestwaf_flags()
    assert "--randomDelay" in flags
    assert flags[flags.index("--randomDelay") + 1] == "1"


def test_gotestwaf_no_cap_is_clean_no_op():
    saved = settings.engagement_rps
    settings.engagement_rps = 0
    try:
        # No cap -> no pacing flags at all; GoTestWAF keeps its own polite defaults.
        assert eng.gotestwaf_flags() == [] or "--sendDelay" not in eng.gotestwaf_flags()
    finally:
        settings.engagement_rps = saved


# --------------------------------------------------------------------------- #
#  DockerSandbox hardening contract — strict by default, relaxed only on ask   #
# --------------------------------------------------------------------------- #
from app.core.docker_sandbox import DockerSandbox


def test_sandbox_is_hardened_by_default():
    # Every existing adapter relies on these: read-only root + no privilege escalation,
    # no extra caps, no enlarged shm.
    cmd = DockerSandbox("img").build_cmd(["--flag"])
    assert "--read-only" in cmd
    assert "no-new-privileges" in cmd
    assert "--cap-add" not in cmd
    assert "--shm-size" not in cmd
    assert cmd[-2:] == ["img", "--flag"]


def test_sandbox_chrome_relaxations_are_opt_in():
    # The browser path (GoTestWAF chrome client) needs a writable FS, bigger /dev/shm
    # and SYS_ADMIN for Chrome's sandbox namespaces — and NOTHING else should.
    cmd = DockerSandbox("img", read_only=False, no_new_privileges=False,
                        shm_size="1g", cap_add=["SYS_ADMIN"], cpus="2").build_cmd([])
    assert "--read-only" not in cmd
    assert "no-new-privileges" not in cmd
    assert ("--shm-size" in cmd) and ("1g" in cmd)
    assert cmd[cmd.index("--cap-add") + 1] == "SYS_ADMIN"
    assert cmd[cmd.index("--cpus") + 1] == "2"
