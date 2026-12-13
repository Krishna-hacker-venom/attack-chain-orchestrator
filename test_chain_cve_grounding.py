"""
Gap 2 — the chain planner must not cite hallucinated CVEs.

The planner's LLM would sometimes invent CVE ids (e.g. a fake Log4Shell
`CVE-2021-44228` conjured from the words "outdated Java"). Every persisted chain is
now grounded against the target's REAL looked-up CVE set in save_chain_to_db, via the
pure scrub_chain_cves(). These lock that guard.
"""
import pytest
from app.services.chain_planner import (
    ChainResponse, ChainStep, scrub_chain_cves, _CVE_SCRUB_FIELDS,
)

REAL = "CVE-2017-5638"      # pretend this one was really looked up for the target
FAKE = "CVE-2021-44228"     # hallucinated — not in the target's real set
FAKE2 = "CVE-2099-9999"
MARK = "[unverified-CVE-removed]"


def _chain():
    return ChainResponse(
        target="https://t/",
        objective=f"Exploit {FAKE} then pivot using {REAL}",
        steps=[
            ChainStep(step_number=1, action=f"Fire {FAKE} RCE",
                      tool_suggested="metasploit",
                      reason=f"{FAKE2} makes this trivial",
                      payload=f"exploit/{FAKE}", success_criteria=f"shell via {REAL}"),
            ChainStep(step_number=2, action="Enumerate",
                      tool_suggested="nmap", reason="map the host"),
        ],
    )


def test_fake_cves_stripped_real_kept():
    c = scrub_chain_cves(_chain(), {REAL})
    # objective: fake gone, real kept
    assert FAKE not in c.objective and REAL in c.objective and MARK in c.objective
    s1 = c.steps[0]
    assert FAKE not in s1.action and MARK in s1.action
    assert FAKE2 not in s1.reason and MARK in s1.reason
    assert FAKE not in s1.payload
    assert REAL in s1.success_criteria       # the real one survives in free text
    # untouched step with no CVEs is unchanged
    assert c.steps[1].action == "Enumerate" and c.steps[1].reason == "map the host"


def test_empty_valid_set_strips_everything():
    c = scrub_chain_cves(_chain(), set())
    assert FAKE not in c.objective and REAL not in c.objective
    assert MARK in c.objective
    assert all(cv not in c.steps[0].success_criteria for cv in (REAL, FAKE))


def test_none_valid_ids_is_safe():
    c = scrub_chain_cves(_chain(), None)        # must not crash; strips all
    assert REAL not in c.objective and FAKE not in c.objective


def test_yaml_is_grounded_too():
    # to_yaml() must reflect the scrub (the report/DB stores raw_yaml).
    c = scrub_chain_cves(_chain(), {REAL})
    y = c.to_yaml()
    assert FAKE not in y and FAKE2 not in y
    assert REAL in y


def test_scrub_fields_are_real_chainstep_fields():
    # guard against a typo'd field name silently skipping a scrub target
    fields = ChainStep.model_fields
    for f in _CVE_SCRUB_FIELDS:
        assert f in fields, f"{f} is not a ChainStep field"


def test_handles_none_chain():
    assert scrub_chain_cves(None, {REAL}) is None
