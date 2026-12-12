"""
app/core/engagement.py

Translates the engagement profile (app.core.config: ENGAGEMENT_RPS,
ENGAGEMENT_HEADER) into tool-specific CLI flags, so every adapter applies the
program's rules — request-rate cap and a mandatory identification header
(e.g. Intigriti's `X-Intigriti: <username>`) — the same way.

When the profile is unset (local lab defaults), these return empty lists and the
adapters behave exactly as before.
"""

import time as _time

from app.core.config import settings


def _header() -> str:
    """Program identification header (e.g. Intigriti's `X-Intigriti: <user>`)."""
    return (settings.engagement_header or "").strip()


def _auth() -> str:
    """Authenticated-session header (Cookie / Authorization) for logged-in scanning."""
    return (settings.engagement_auth or "").strip()


def header_lines() -> list[str]:
    """Every header line to attach to an outbound scan request, in order: the
    identification header first, then the authenticated-session header. Either may
    be empty; unset ones are dropped. This is the single source of truth every
    adapter uses, so identification + auth are applied the same way everywhere."""
    return [h for h in (_header(), _auth()) if h]


def request_headers() -> dict:
    """header_lines() parsed into a {name: value} dict, for python-httpx based
    adapters (whatweb builtin, schemathesis pre-check, waf probes, IDOR tester)."""
    out: dict[str, str] = {}
    for line in header_lines():
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out[name.strip()] = value.strip()
    return out


def _rps() -> int:
    try:
        return int(settings.engagement_rps or 0)
    except (TypeError, ValueError):
        return 0


class Pacer:
    """Proactive inter-request pacer for the python-httpx probes (WAF evasion,
    IDOR) — the counterpart to the `-rate-limit` flags the CLI tools get. It blocks
    just enough between calls to keep the outbound request rate at or below the
    engagement RPS cap, so probing stays low-and-slow inside the program's limit
    instead of bursting and tripping a rate/reputation ban. No-op when no cap is
    configured (local lab). Not thread-safe: use one Pacer per probe run."""

    def __init__(self, rps: int | None = None):
        cap = _rps() if rps is None else rps
        self.min_interval = (1.0 / cap) if cap and cap > 0 else 0.0
        self._last = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        remaining = self.min_interval - (_time.monotonic() - self._last)
        if remaining > 0:
            _time.sleep(remaining)
        self._last = _time.monotonic()


def nuclei_flags() -> list[str]:
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-rate-limit", str(_rps())]
    for line in header_lines():
        flags += ["-H", line]
    return flags


def httpx_flags() -> list[str]:
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-rate-limit", str(_rps())]
    for line in header_lines():
        flags += ["-H", line]
    return flags


def sqlmap_flags() -> list[str]:
    flags: list[str] = []
    lines = header_lines()
    if lines:
        # sqlmap --headers takes multiple headers separated by a literal newline.
        flags.append("--headers=" + "\\n".join(lines))
    if _rps() > 0:
        # sqlmap has no rps cap; approximate with an inter-request delay (seconds).
        flags.append(f"--delay={round(1.0 / _rps(), 3)}")
    return flags


def xsstrike_flags() -> list[str]:
    """XSStrike flags: an inter-request delay honouring the engagement rate cap
    (`-d`, seconds) plus `--headers` (one raw newline-separated header string).
    Rate-cap handling lives HERE, the single source of truth — adapters must not
    re-derive it inline."""
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-d", str(round(1.0 / _rps(), 3))]
    lines = header_lines()
    if lines:
        flags += ["--headers", "\n".join(lines)]
    return flags


def katana_flags() -> list[str]:
    """Katana flags: the engagement rate cap (`-rate-limit`, req/s) plus a
    repeatable `-H "Name: value"`. Rate-cap handling lives HERE, the single source
    of truth — adapters must not re-derive it inline."""
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-rate-limit", str(_rps())]
    for line in header_lines():
        flags += ["-H", line]
    return flags


def schemathesis_flags() -> list[str]:
    """Schemathesis flags: the engagement rate cap (`--rate-limit <n>/s`) plus
    repeatable `-H` headers for authenticated API testing. Rate-cap handling lives
    HERE, the single source of truth — the adapter must not re-derive it inline."""
    flags: list[str] = []
    if _rps() > 0:
        flags += ["--rate-limit", f"{_rps()}/s"]
    for line in header_lines():
        flags += ["-H", line]
    return flags


def default_target() -> str:
    """The primary target URL the dashboard (/ui) and engage flow default to, so the
    UI is NOT hard-wired to any one target (e.g. Juice Shop). Precedence:
      1. ENGAGEMENT_TARGET, if set (use verbatim — honours scheme/port/path)
      2. else the first ENGAGEMENT_SCOPE entry: a URL is used as-is; a bare host (CIDR
         suffix dropped) is wrapped as https://host
      3. else empty (nothing configured)."""
    t = (getattr(settings, "engagement_target", "") or "").strip()
    if t:
        return t
    first = next((s.strip() for s in (settings.engagement_scope or "").split(",") if s.strip()), "")
    if not first:
        return ""
    if "://" in first:
        return first
    host = first.split("/")[0]            # drop any CIDR suffix
    return f"https://{host}" if host else ""


def describe() -> dict:
    """Human-readable snapshot of the active engagement rules (for /health etc.).
    Never leaks the auth header value — only whether one is set."""
    return {
        "name": getattr(settings, "engagement_name", "") or None,
        "scope": settings.engagement_scope or "* (unrestricted — no scope set)",
        "default_target": default_target() or None,
        "rps_cap": _rps() or None,
        "header": _header() or None,
        "authenticated": bool(_auth()),
        "external_llm": {
            "allowed": bool(getattr(settings, "allow_external_llm", True)),
            "base_url": getattr(settings, "llm_base_url", "") or None,
        },
    }
