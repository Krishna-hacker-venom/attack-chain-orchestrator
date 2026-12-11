"""
app/services/authz_tester.py

IDOR / BOLA authorization tester — the capability needed for access-control
challenges (e.g. "read another user's submission/record"). It replays one request
as the resource *owner* and as an *attacker* identity and judges whether the
attacker improperly obtained the owner's resource.

It does no scanning of its own; it just sends the exact request you give it, under
two identities, and diffs the results. Scope is enforced on the URL, and the
engagement identification header (if configured) is attached to every request.

The verdict logic (`judge`) is a pure function so it can be unit-tested without
touching any network or live target.
"""

import re
from dataclasses import dataclass
from typing import Optional

import httpx

from app.core.scope_guard import ScopeGuard
from app.core.engagement import request_headers as _engagement_request_headers


VULNERABLE = "VULNERABLE"
SAFE = "SAFE"
INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class AuthzResult:
    method: str
    url: str
    owner_status: Optional[int]
    attacker_status: Optional[int]
    verdict: str
    detail: str
    flag: Optional[str] = None
    attacker_body_excerpt: str = ""


def judge(owner_status: Optional[int], owner_text: str,
          attacker_status: Optional[int], attacker_text: str,
          flag_regex: Optional[str] = None) -> tuple[str, str, Optional[str]]:
    """Decide whether the attacker improperly accessed the owner's resource.

    Returns (verdict, detail, flag_if_any). Pure — no I/O.
    """
    owner_text = owner_text or ""
    attacker_text = attacker_text or ""

    # A flag match in the attacker's response is the strongest signal.
    flag = None
    if flag_regex:
        m = re.search(flag_regex, attacker_text)
        if m:
            flag = m.group(0)

    attacker_ok = isinstance(attacker_status, int) and 200 <= attacker_status < 400

    if flag:
        return VULNERABLE, f"attacker response contains flag/marker ({attacker_status})", flag

    if attacker_status in (401, 403):
        return SAFE, f"attacker correctly denied ({attacker_status})", None

    if attacker_ok:
        owner_ok = isinstance(owner_status, int) and 200 <= owner_status < 400
        # If we have an owner baseline and the bodies match, the attacker got the
        # owner's exact resource -> IDOR.
        if owner_ok and owner_text.strip() and owner_text == attacker_text:
            return VULNERABLE, "attacker received the owner's exact resource (bodies identical)", None
        # No owner baseline supplied, but attacker got a non-empty 2xx for a
        # resource that isn't theirs -> likely IDOR, flag for manual confirmation.
        if not owner_ok and attacker_text.strip():
            return VULNERABLE, f"attacker got {attacker_status} with data for a resource it should not own", None
        return INCONCLUSIVE, f"attacker {attacker_status}, owner {owner_status}: bodies differ — inspect manually", None

    return INCONCLUSIVE, f"attacker {attacker_status}, owner {owner_status}", None


class AuthzTester:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard

    def _send(self, method: str, url: str, token: Optional[str],
              auth_header: str, token_prefix: str, verify: bool) -> httpx.Response:
        # Engagement identification + (optionally) the configured auth-session header.
        # A per-call `token` for THIS identity still wins over a configured auth
        # header on the same header name (IDOR tests swap identities explicitly).
        headers = dict(_engagement_request_headers())
        if token:
            headers[auth_header] = f"{token_prefix}{token}"
        return httpx.request(method.upper(), url, headers=headers, timeout=20,
                             verify=verify, follow_redirects=False)

    def test(self, method: str, url: str,
             owner_token: Optional[str] = None,
             attacker_token: Optional[str] = None,
             auth_header: str = "Authorization",
             token_prefix: str = "Bearer ",
             flag_regex: Optional[str] = None,
             verify: bool = True) -> AuthzResult:
        """Replay `method url` as owner (optional baseline) and attacker, and judge."""
        self.scope_guard.validate_or_raise(url)

        owner_status = owner_text = None
        if owner_token is not None:
            r = self._send(method, url, owner_token, auth_header, token_prefix, verify)
            owner_status, owner_text = r.status_code, r.text

        ar = self._send(method, url, attacker_token, auth_header, token_prefix, verify)
        attacker_status, attacker_text = ar.status_code, ar.text

        verdict, detail, flag = judge(owner_status, owner_text or "",
                                      attacker_status, attacker_text, flag_regex)
        return AuthzResult(
            method=method.upper(), url=url,
            owner_status=owner_status, attacker_status=attacker_status,
            verdict=verdict, detail=detail, flag=flag,
            attacker_body_excerpt=(attacker_text or "")[:500],
        )
