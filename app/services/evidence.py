"""
app/services/evidence.py

Evidence capture — the foundation for turning noisy HYPOTHESIS findings into
trustworthy, reproducible, grounded results (gaps #1 false-positives, #4
reproducible report, #5 grounded AI).

capture_http() sends ONE scope-guarded, non-destructive (GET-only) request and
returns a dict ready to persist as an models.finding.Evidence row: the exact
request + response, with secrets redacted and a SHA-256 of the full response body
for integrity. to_curl() renders a copy-paste reproduction command (also redacted).

Nothing here exploits: it re-observes. It never sends auth/cookie values to logs or
to the DB — those are replaced with "<redacted>" before anything is stored.
"""

import hashlib
import json
import uuid
from typing import Optional

from app.core.scope_guard import scoped_get, ScopeEscapeError

# Header names whose VALUES must never be stored (secrets / identity). Compared
# case-insensitively. The engagement identification/auth headers are covered by the
# generic Authorization/Cookie/token matches plus an explicit prefix check below.
_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization",
                   "x-api-token", "x-api-key", "api-key"}
_SECRET_SUBSTRINGS = ("token", "secret", "auth", "session", "cookie", "x-intigriti",
                      "x-hackerone", "x-bug-bounty")

_SNIPPET_MAX = 2000


def _redact_headers(headers: Optional[dict]) -> dict:
    """Return a copy of headers with secret values replaced by '<redacted>'."""
    out = {}
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk in _SECRET_HEADERS or any(s in lk for s in _SECRET_SUBSTRINGS):
            out[k] = "<redacted>"
        else:
            out[k] = v
    return out


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def capture_http(url: str, *, params: Optional[dict] = None,
                 headers: Optional[dict] = None, timeout: int = 15,
                 finding_id: Optional[int] = None, scan_id: Optional[str] = None,
                 note: Optional[str] = None):
    """Non-destructive GET capture. Returns (evidence_dict, response_or_None).

    evidence_dict is ready to build a models.finding.Evidence row. On a scope escape
    or request error it returns an evidence dict carrying the error in `note` and a
    None response, so callers can record the attempt without raising."""
    base = {
        "finding_id": finding_id, "scan_id": scan_id, "method": "GET", "url": url,
        "req_headers": json.dumps(_redact_headers(headers)) if headers else None,
        "req_body": None,
    }
    try:
        r = scoped_get(url, params=params, timeout=timeout, headers=headers or None)
    except ScopeEscapeError as e:
        return {**base, "note": f"scope-escape blocked: {e}"}, None
    except Exception as e:
        return {**base, "note": f"request failed: {e}"}, None

    body = r.text or ""
    ev = {
        **base,
        # httpx echoes the FINAL request URL after any in-scope redirects.
        "url": str(r.request.url) if r.request else url,
        "resp_status": r.status_code,
        "resp_headers": json.dumps(_redact_headers(dict(r.headers))),
        "resp_snippet": body[:_SNIPPET_MAX],
        "resp_sha256": _sha256(body),
        "note": note,
    }
    return ev, r


def to_evidence_kwargs(ev: dict, *, target: str, finding_id: Optional[int] = None,
                       source_tool: str = "validator",
                       chain_id: Optional[str] = None) -> dict:
    """Map a capture_http() dict onto the SHARED models.artifacts.Evidence columns —
    we reuse that table (spec `evidence`) rather than add a new one. The full
    redacted req/resp goes into `content` as JSON; `sha256` is the response-body
    integrity hash. Build a row with `Evidence(**to_evidence_kwargs(...))`."""
    return {
        "evidence_id": uuid.uuid4().hex,
        "target": (target or ev.get("url") or "")[:255],
        "finding_id": finding_id,
        "chain_id": chain_id,
        "source_tool": source_tool,
        "sha256": ev.get("resp_sha256") or "",
        "content": json.dumps(ev, ensure_ascii=False),
    }


def summarize_evidence(content: str) -> Optional[dict]:
    """Turn a stored Evidence.content JSON string into a compact proof bundle for the
    report: the repro curl, the response status, a short body snippet, the integrity
    hash, and any note (e.g. the validator's verdict). Returns None if unparseable."""
    try:
        ev = json.loads(content or "")
    except (ValueError, TypeError):
        return None
    if not isinstance(ev, dict):
        return None
    return {
        "curl": to_curl(ev),
        "status": ev.get("resp_status"),
        "snippet": (ev.get("resp_snippet") or "")[:500],
        "sha256": ev.get("resp_sha256"),
        "note": ev.get("note"),
        "url": ev.get("url"),
    }


def to_curl(ev: dict) -> str:
    """Render a copy-paste reproduction command from an evidence dict. Secret header
    values stay redacted — the operator substitutes their own session when reproducing."""
    parts = ["curl", "-s", "-i"]
    method = (ev.get("method") or "GET").upper()
    if method != "GET":
        parts += ["-X", method]
    try:
        hdrs = json.loads(ev.get("req_headers") or "{}")
    except (ValueError, TypeError):
        hdrs = {}
    for k, v in hdrs.items():
        parts += ["-H", f"'{k}: {v}'"]
    url = ev.get("url") or ""
    parts.append(f"'{url}'")
    return " ".join(parts)
