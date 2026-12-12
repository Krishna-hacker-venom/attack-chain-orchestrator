"""
Unrestricted-scope tests.

When ENGAGEMENT_SCOPE is empty (no scope defined), ScopeGuard runs UNRESTRICTED:
every target is allowed, so programs where nothing is out of scope need no scope
config and never get a spurious "out of scope. Access denied." A scope that IS set
still enforces exactly as before. Hermetic (no live DNS — out-of-scope host is
`.invalid`, which never resolves).
"""
import pytest
from fastapi import HTTPException

from app.core.scope_guard import ScopeGuard


def test_empty_scope_is_unrestricted():
    g = ScopeGuard([])
    assert g.unrestricted is True
    # Any target allowed — no denial, no DNS lookup needed.
    assert g.is_allowed("http://anything.example.org/x") is True
    assert g.is_allowed("10.1.2.3") is True
    g.validate_or_raise("https://some-client.com/app")   # must not raise


def test_whitespace_only_scope_is_unrestricted():
    # A scope of blank/whitespace entries == no scope defined.
    assert ScopeGuard(["", "  "]).unrestricted is True


def test_defined_scope_still_enforces():
    g = ScopeGuard(["example.com"])
    assert g.unrestricted is False
    assert g.is_allowed("http://example.com/x") is True
    assert g.is_allowed("http://out-of-scope.invalid/x") is False
    with pytest.raises(HTTPException) as ei:
        g.validate_or_raise("http://out-of-scope.invalid/x")
    assert ei.value.status_code == 403
