import ipaddress
import os
import socket
from typing import List
from urllib.parse import urlparse
from fastapi import HTTPException


class ScopeGuard:
    def __init__(self, allowed_targets: List[str]):
        """
        allowed_targets mein ab teen cheezein ho sakti hain:
        - IP/CIDR: "10.0.0.0/24"
        - Hostname: "localhost", "example.com"
        - URL: "http://localhost:3000"

        Agar allowed_targets KHAALI hai (koi scope define nahi) to guard
        *unrestricted* mode mein chala jaata hai: har target allowed. Yeh deliberate
        hai — kuch programs mein kuch bhi out-of-scope nahi hota, to baar-baar scope
        configure karne ki zaroorat na pade. SAFE_MODE, rate-cap aur detection-only
        contract tab bhi alag se apply hote hain.
        """
        self.allowed_networks = []
        self.allowed_hostnames = set()
        self.unrestricted = not [t for t in (allowed_targets or []) if str(t).strip()]

        for target in allowed_targets:
            # Pehle URL se host nikaalo agar scheme present hai
            parsed = urlparse(target if "://" in target else f"//{target}")
            host = parsed.hostname or target

            try:
                self.allowed_networks.append(ipaddress.ip_network(host, strict=False))
            except ValueError:
                # IP nahi hai, to hostname treat karo (case-insensitive)
                self.allowed_hostnames.add(host.lower())

    def reload(self, allowed_targets: List[str]):
        """Rebuild the allow-list IN PLACE (same object), so every adapter/router that
        captured this ScopeGuard at startup immediately sees the new scope — no restart.
        Used by POST /engagement/configure. Empty list -> unrestricted (see __init__)."""
        self.__init__(allowed_targets or [])

    def _extract_host(self, target: str) -> str:
        """URL, host:port, ya bare host/IP se sirf hostname nikaalo."""
        if "://" in target:
            return urlparse(target).hostname or target
        # "localhost:3000" jaisa format bhi handle karo
        return target.split(":")[0].split("/")[0]

    def is_allowed(self, target: str) -> bool:
        # 0. Unrestricted mode (no scope configured): sab allowed. Jab koi scope hi
        #    nahi, to kuch bhi "out of scope" nahi hota.
        if self.unrestricted:
            return True

        host = self._extract_host(target)

        # 1. Hostname direct match (allowlist mein "localhost" hai)
        if host.lower() in self.allowed_hostnames:
            return True

        # 2. IP/CIDR match
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in net for net in self.allowed_networks):
                return True
        except ValueError:
            pass

        # 3. Hostname resolve karke IP match try karo (optional, DNS lookup)
        try:
            resolved_ip = ipaddress.ip_address(socket.gethostbyname(host))
            if any(resolved_ip in net for net in self.allowed_networks):
                return True
        except (socket.gaierror, ValueError):
            pass

        return False

    def validate_or_raise(self, target: str):
        if not self.is_allowed(target):
            raise HTTPException(
                status_code=403,
                detail=f"Target {target} is out of scope. Access denied.",
            )


class ScopePathError(Exception):
    """Raised when a SAST path is missing or would escape the allowed filesystem
    roots — the filesystem analog of an out-of-scope network target."""


def _default_sast_roots() -> List[str]:
    """SAST roots from config (SAST_ALLOWED_ROOTS), else this project's root dir.
    Lazy import so this module stays import-safe without config."""
    try:
        from app.core.config import settings
        roots = [r.strip() for r in (getattr(settings, "sast_allowed_roots", "") or "").split(",") if r.strip()]
    except Exception:
        roots = []
    if roots:
        return roots
    # app/core/scope_guard.py -> app/core -> app -> <repo root>
    return [os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))]


def resolve_local_path_in_scope(path: str, allowed_roots: "List[str] | None" = None) -> str:
    """Resolve `path` to a real absolute path and confine it to the allowed roots.

    This is the filesystem counterpart of ScopeGuard: SAST tools (semgrep/codeql)
    read local source, so a path must be verified NOT to escape the allow-list via
    `..`, symlinks, or an absolute path elsewhere (e.g. /etc, ~/.ssh). Returns the
    canonical real path on success; raises ScopePathError otherwise."""
    roots = allowed_roots or _default_sast_roots()
    real = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    if not os.path.exists(real):
        raise ScopePathError(f"path does not exist: {path}")
    for root in roots:
        rroot = os.path.realpath(os.path.abspath(os.path.expanduser(root)))
        if real == rroot or real.startswith(rroot + os.sep):
            return real
    raise ScopePathError(f"path {path!r} is outside the allowed SAST roots {roots}")


class ScopeEscapeError(Exception):
    """Raised when following an HTTP redirect would leave the authorized scope.

    A target can 30x to an out-of-scope host (open-redirect, auth bounce, CDN
    edge). If an adapter blindly `follow_redirects=True`, the next request — with
    the engagement's auth/identification headers attached — lands on a host we are
    NOT authorized to touch. The scope check at the route only validates the first
    URL, so redirect following must be guarded separately."""


def _default_guard() -> "ScopeGuard":
    """Build a ScopeGuard from the configured engagement scope (lazy import so this
    module stays import-safe even if config is unavailable)."""
    try:
        from app.core.config import settings
        targets = [t.strip() for t in (settings.engagement_scope or "").split(",") if t.strip()]
    except Exception:
        targets = []
    # Empty -> ScopeGuard runs unrestricted (no scope defined = nothing out of scope).
    return ScopeGuard(targets)


def scope_redirect_hook(guard: "ScopeGuard | None" = None):
    """An httpx *response* event-hook that aborts a redirect chain the moment it
    would leave scope. httpx calls response hooks for each redirect response before
    following it, so raising here stops the off-scope request from ever being sent.
    In-scope redirects (e.g. http->https on the same host) pass through untouched."""
    g = guard or _default_guard()

    def _hook(response):
        if not response.is_redirect:
            return
        location = response.headers.get("location", "")
        if not location:
            return
        next_url = str(response.url.join(location))
        if not g.is_allowed(next_url):
            raise ScopeEscapeError(
                f"redirect to out-of-scope target blocked: {next_url}"
            )

    return _hook


def scoped_get(url: str, *, guard: "ScopeGuard | None" = None, **kwargs):
    """Drop-in replacement for httpx.get that follows redirects only while they
    stay in scope. A hop leaving scope raises ScopeEscapeError (chain aborted)."""
    import httpx

    kwargs.setdefault("follow_redirects", True)
    hooks = dict(kwargs.pop("event_hooks", {}) or {})
    hooks["response"] = list(hooks.get("response", [])) + [scope_redirect_hook(guard)]
    with httpx.Client(event_hooks=hooks) as client:
        return client.get(url, **kwargs)


import time
import hmac
import hashlib
import json
from collections import defaultdict
from datetime import datetime, timezone


class RateLimiter:
    """Simple in-memory sliding-window rate limiter, per (tool, target)."""

    def __init__(self, max_calls: int = 5, window_seconds: int = 60):
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._calls = defaultdict(list)  # key -> list of timestamps

    def allow(self, tool_name: str, target: str) -> bool:
        key = f"{tool_name}:{target}"
        now = time.time()
        window_start = now - self.window_seconds
        self._calls[key] = [t for t in self._calls[key] if t > window_start]
        if len(self._calls[key]) >= self.max_calls:
            return False
        self._calls[key].append(now)
        return True


class ScanWindowGuard:
    """Validates that the current time falls within an allowed scan window."""

    def __init__(self, start_hour: int = 0, end_hour: int = 24):
        self.start_hour = start_hour
        self.end_hour = end_hour

    def check_scan_window(self) -> bool:
        now_hour = datetime.now(timezone.utc).hour
        if self.start_hour <= self.end_hour:
            return self.start_hour <= now_hour < self.end_hour
        return now_hour >= self.start_hour or now_hour < self.end_hour


def generate_signed_snapshot(project_id: str, allowed_targets: list, secret_key: str) -> dict:
    """Creates an HMAC-SHA256 signed snapshot of the current scope."""
    payload = {
        "project_id": project_id,
        "allowed_targets": sorted(allowed_targets),
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    payload_bytes = json.dumps(payload, sort_keys=True).encode()
    signature = hmac.new(secret_key.encode(), payload_bytes, hashlib.sha256).hexdigest()
    return {**payload, "signature": signature}


def verify_snapshot(snapshot: dict, secret_key: str) -> bool:
    """Re-computes the HMAC over the snapshot body and compares to the stored signature."""
    received_sig = snapshot.get("signature")
    body = {k: v for k, v in snapshot.items() if k != "signature"}
    payload_bytes = json.dumps(body, sort_keys=True).encode()
    expected_sig = hmac.new(secret_key.encode(), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(received_sig or "", expected_sig)
