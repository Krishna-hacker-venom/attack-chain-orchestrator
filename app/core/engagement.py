"""
app/core/engagement.py

Translates the engagement profile (app.core.config: ENGAGEMENT_RPS,
ENGAGEMENT_HEADER) into tool-specific CLI flags, so every adapter applies the
program's rules — request-rate cap and a mandatory identification header
(e.g. Intigriti's `X-Intigriti: <username>`) — the same way.

When the profile is unset (local lab defaults), these return empty lists and the
adapters behave exactly as before.
"""

from app.core.config import settings


def _header() -> str:
    return (settings.engagement_header or "").strip()


def _rps() -> int:
    try:
        return int(settings.engagement_rps or 0)
    except (TypeError, ValueError):
        return 0


def nuclei_flags() -> list[str]:
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-rate-limit", str(_rps())]
    if _header():
        flags += ["-H", _header()]
    return flags


def httpx_flags() -> list[str]:
    flags: list[str] = []
    if _rps() > 0:
        flags += ["-rate-limit", str(_rps())]
    if _header():
        flags += ["-H", _header()]
    return flags


def sqlmap_flags() -> list[str]:
    flags: list[str] = []
    if _header():
        flags.append(f"--headers={_header()}")
    if _rps() > 0:
        # sqlmap has no rps cap; approximate with an inter-request delay (seconds).
        flags.append(f"--delay={round(1.0 / _rps(), 3)}")
    return flags


def describe() -> dict:
    """Human-readable snapshot of the active engagement rules (for /health etc.)."""
    return {
        "scope": settings.engagement_scope,
        "rps_cap": _rps() or None,
        "header": _header() or None,
    }
