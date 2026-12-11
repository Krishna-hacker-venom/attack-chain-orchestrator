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
    """XSStrike `--headers` takes one raw header string (newline-separated)."""
    lines = header_lines()
    return ["--headers", "\n".join(lines)] if lines else []


def katana_flags() -> list[str]:
    """Katana takes a repeatable `-H "Name: value"`."""
    flags: list[str] = []
    for line in header_lines():
        flags += ["-H", line]
    return flags


def describe() -> dict:
    """Human-readable snapshot of the active engagement rules (for /health etc.).
    Never leaks the auth header value — only whether one is set."""
    return {
        "scope": settings.engagement_scope,
        "rps_cap": _rps() or None,
        "header": _header() or None,
        "authenticated": bool(_auth()),
        "external_llm": {
            "allowed": bool(getattr(settings, "allow_external_llm", True)),
            "base_url": getattr(settings, "llm_base_url", "") or None,
        },
    }
