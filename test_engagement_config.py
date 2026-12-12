"""
In-tool engagement configuration tests.

Covers the two building blocks behind POST /engagement/configure:
  - upsert_env: replaces existing .env keys in place, appends new ones, and leaves
    every other line (secrets, comments) untouched.
  - ScopeGuard.reload: rebuilds the allow-list IN PLACE, so a captured reference sees
    the new scope immediately (the mechanism that makes a scope change apply without a
    restart), including flipping to/from unrestricted.
"""
from app.core.env_writer import upsert_env
from app.core.scope_guard import ScopeGuard


def test_upsert_replaces_and_appends_preserving_rest(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "SECRET_KEY=keep-me\n"
        "ENGAGEMENT_SCOPE=old.com\n"
        "# a comment\n"
        "GROQ_API_KEY=gsk_keep\n"
    )
    n = upsert_env(str(env), {
        "ENGAGEMENT_SCOPE": "new.com,api.new.com",   # replace in place
        "ENGAGEMENT_NAME": "Acme",                    # append (new key)
        "ENGAGEMENT_AUTH": "Cookie: s=a=b=c",         # value with multiple '='
    })
    out = env.read_text()
    assert n == 3
    assert "ENGAGEMENT_SCOPE=new.com,api.new.com" in out
    assert "ENGAGEMENT_SCOPE=old.com" not in out       # old value gone
    assert "ENGAGEMENT_NAME=Acme" in out
    assert "ENGAGEMENT_AUTH=Cookie: s=a=b=c" in out     # full value kept
    # untouched lines survive exactly
    assert "SECRET_KEY=keep-me" in out
    assert "GROQ_API_KEY=gsk_keep" in out
    assert "# a comment" in out


def test_scope_reload_applies_in_place_to_held_reference():
    guard = ScopeGuard(["example.com"])
    captured = guard                                    # an adapter would hold this
    assert guard.is_allowed("http://example.com/x") is True
    assert guard.is_allowed("http://new.com/x") is False

    guard.reload(["new.com"])                           # same object, new scope
    assert captured.is_allowed("http://new.com/x") is True      # reference sees it
    assert captured.is_allowed("http://example.com/x") is False
    assert captured.unrestricted is False


def test_scope_reload_to_empty_is_unrestricted():
    guard = ScopeGuard(["example.com"])
    guard.reload([])
    assert guard.unrestricted is True
    assert guard.is_allowed("http://anything.at.all/x") is True
