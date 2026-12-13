"""
Engagement rate-cap regression test.

The lesson this locks in: EVERY request-generating tool must carry the program's
rate cap (ENGAGEMENT_RPS). The rate-cap logic lives in ONE place — app.core.engagement's
`*_flags()` helpers and `Pacer` — and adapters must delegate to it, never re-derive
it inline. If someone adds a new scanner that bypasses engagement.py, this test fails.

Covers the CLI tools (flags) and the python-httpx probes (Pacer). Hermetic: it only
sets settings.engagement_rps and inspects the produced flags — no network, no binaries.
"""
import pytest

from app.core.config import settings
from app.core import engagement as eng


@pytest.fixture
def rps5():
    """Pin the engagement profile to 5 req/s + an identification header for the test,
    then restore whatever was configured before."""
    saved_rps, saved_hdr = settings.engagement_rps, settings.engagement_header
    settings.engagement_rps = 5
    settings.engagement_header = "X-Program: tester"
    try:
        yield 5
    finally:
        settings.engagement_rps, settings.engagement_header = saved_rps, saved_hdr


def _pairs(flags):
    """[a, b, c, d] -> [(a, b), (c, d)] so '-flag value' pairs are easy to assert."""
    return list(zip(flags[::2], flags[1::2]))


def test_every_cli_tool_carries_the_rate_cap(rps5):
    # ProjectDiscovery tools + httpx: `-rate-limit <rps>`
    for name, flags in (("nuclei", eng.nuclei_flags()),
                        ("httpx", eng.httpx_flags()),
                        ("katana", eng.katana_flags())):
        assert ("-rate-limit", "5") in _pairs(flags), f"{name} dropped the rate cap: {flags}"

    # schemathesis: `--rate-limit 5/s`
    assert ("--rate-limit", "5/s") in _pairs(eng.schemathesis_flags()), eng.schemathesis_flags()

    # sqlmap has no rps flag -> approximated by an inter-request --delay of 1/rps s.
    assert "--delay=0.2" in eng.sqlmap_flags(), eng.sqlmap_flags()

    # XSStrike `-d` is an inter-request delay in seconds (1/rps).
    assert ("-d", "0.2") in _pairs(eng.xsstrike_flags()), eng.xsstrike_flags()

    # dalfox v3 global request/second cap `--rate-limit <rps>` pinned to one worker.
    dfx = _pairs(eng.dalfox_flags())
    assert ("--rate-limit", "5") in dfx, eng.dalfox_flags()
    assert ("--workers", "1") in dfx, eng.dalfox_flags()

    # Metasploit has no global req/s flag -> global THREADS pinned to 1, and the driver
    # sleeps 1/rps between modules.
    assert "setg THREADS 1" in eng.metasploit_setg_lines(), eng.metasploit_setg_lines()
    assert eng.inter_module_delay() == pytest.approx(0.2)


def test_identification_header_still_rides_along(rps5):
    # Closing the rate-cap gap must not drop the program identification header.
    for flags in (eng.nuclei_flags(), eng.httpx_flags(), eng.katana_flags(),
                  eng.schemathesis_flags(), eng.dalfox_flags()):
        assert "X-Program: tester" in flags, flags
    assert "X-Program: tester" in "".join(eng.xsstrike_flags())


def test_no_cap_configured_is_a_clean_no_op():
    saved = settings.engagement_rps
    settings.engagement_rps = 0
    try:
        for flags in (eng.nuclei_flags(), eng.httpx_flags(), eng.katana_flags(),
                      eng.schemathesis_flags(), eng.sqlmap_flags(), eng.xsstrike_flags(),
                      eng.dalfox_flags()):
            joined = " ".join(flags)
            assert "rate-limit" not in joined and "--delay" not in joined and " -d " not in f" {joined} ", flags
        # Metasploit: no THREADS pin and no inter-module sleep when uncapped.
        assert "setg THREADS 1" not in eng.metasploit_setg_lines()
        assert eng.inter_module_delay() == 0.0
        # Pacer with no cap must never sleep.
        assert eng.Pacer().min_interval == 0.0
    finally:
        settings.engagement_rps = saved


def test_default_target_resolution():
    """The dashboard target is config-driven, never hard-coded to one host."""
    saved_t, saved_s = settings.engagement_target, settings.engagement_scope
    try:
        # 1. explicit ENGAGEMENT_TARGET wins, verbatim
        settings.engagement_target = "http://localhost:3000"
        settings.engagement_scope = "www.example.com"
        assert eng.default_target() == "http://localhost:3000"
        # 2. blank target -> derived from first scope host (bare host -> https)
        settings.engagement_target = ""
        settings.engagement_scope = "www.example.com,api.example.com"
        assert eng.default_target() == "https://www.example.com"
        # 3. scope entry that is already a URL is used as-is
        settings.engagement_scope = "http://10.0.0.5:8080"
        assert eng.default_target() == "http://10.0.0.5:8080"
        # 4. CIDR suffix is dropped
        settings.engagement_scope = "10.0.0.0/24"
        assert eng.default_target() == "https://10.0.0.0"
        # 5. nothing configured -> empty
        settings.engagement_scope = ""
        assert eng.default_target() == ""
    finally:
        settings.engagement_target, settings.engagement_scope = saved_t, saved_s


def test_pacer_interval_matches_the_cap(rps5):
    # The httpx-probe counterpart to -rate-limit: 5 req/s -> at least 0.2s apart.
    assert eng.Pacer().min_interval == pytest.approx(0.2)
    assert eng.Pacer(rps=10).min_interval == pytest.approx(0.1)


def test_pacer_actually_spaces_requests(rps5):
    import time
    pacer = eng.Pacer()          # 0.2s minimum interval
    pacer.wait()                 # first call: no wait (last=0 was long ago)
    start = time.monotonic()
    pacer.wait()                 # must block ~0.2s
    pacer.wait()                 # and again
    elapsed = time.monotonic() - start
    assert elapsed >= 0.35, f"pacer did not throttle: only {elapsed:.3f}s for 2 intervals"
