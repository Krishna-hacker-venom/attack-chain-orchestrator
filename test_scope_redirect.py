"""
Scope-escape-via-redirect guard tests (hermetic — no network).

A scanner that blindly follows redirects can be bounced to an out-of-scope host
while carrying the engagement's auth headers. scope_redirect_hook must block the
off-scope hop before it is requested, and leave in-scope redirects alone.
"""
import httpx
import pytest

from app.core.scope_guard import ScopeGuard, scope_redirect_hook, ScopeEscapeError


def _redirect(from_url: str, location: str) -> httpx.Response:
    return httpx.Response(
        302,
        headers={"location": location},
        request=httpx.Request("GET", from_url),
    )


def test_out_of_scope_redirect_is_blocked():
    hook = scope_redirect_hook(ScopeGuard(["example.com"]))
    # .invalid never resolves, so is_allowed fails fast without a live DNS lookup.
    resp = _redirect("https://example.com/start", "https://attacker.invalid/steal")
    with pytest.raises(ScopeEscapeError):
        hook(resp)


def test_in_scope_redirect_is_allowed():
    hook = scope_redirect_hook(ScopeGuard(["example.com"]))
    # http -> https on the same in-scope host must pass through untouched.
    hook(_redirect("http://example.com/start", "https://example.com/next"))


def test_relative_redirect_stays_in_scope():
    hook = scope_redirect_hook(ScopeGuard(["example.com"]))
    hook(_redirect("https://example.com/a", "/b"))  # resolves against example.com


def test_non_redirect_response_is_ignored():
    hook = scope_redirect_hook(ScopeGuard(["example.com"]))
    ok = httpx.Response(200, request=httpx.Request("GET", "https://anything.invalid/"))
    hook(ok)  # no Location, not a redirect -> no raise


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
