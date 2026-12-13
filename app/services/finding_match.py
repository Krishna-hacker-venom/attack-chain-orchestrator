"""Match a user-supplied engagement target against the `target` stored on findings, so a
table or report for one target behaves identically no matter how the target was written
(scheme, trailing slash, path, default vs explicit port). Single source of truth reused by
the API (/candidate-findings) and findings-table.sh — pure, stdlib-only, unit-testable."""
from urllib.parse import urlparse


def target_authority(target: str) -> str:
    """Normalized host key for a target/url. scheme (http/https), a trailing slash and a
    path all collapse to one key. A port is kept ONLY when explicitly written and
    non-default, so a bare host h matches http://h and https://h (scheme does not split
    them), while distinct services like localhost:3000 vs localhost:8899 stay separate.
    Returns '' when there is no host (e.g. a local SAST source path)."""
    if not target:
        return ""
    p = urlparse(target if "://" in target else "http://" + target)
    host = (p.hostname or "").lower()
    if not host:
        return ""
    default = 443 if p.scheme == "https" else 80
    if p.port and p.port != default:
        return f"{host}:{p.port}"
    return host


def targets_match(query: str, stored: str) -> bool:
    """True iff `stored` (a finding's target) refers to the same target as `query`.
    Host-based when the query names a host; otherwise a trailing-slash-tolerant string
    match (for host-less targets such as a local source path)."""
    qa = target_authority(query)
    if qa:
        return target_authority(stored) == qa
    return (stored or "").rstrip("/") == (query or "").rstrip("/")
