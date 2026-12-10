import ipaddress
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
        """
        self.allowed_networks = []
        self.allowed_hostnames = set()

        for target in allowed_targets:
            # Pehle URL se host nikaalo agar scheme present hai
            parsed = urlparse(target if "://" in target else f"//{target}")
            host = parsed.hostname or target

            try:
                self.allowed_networks.append(ipaddress.ip_network(host, strict=False))
            except ValueError:
                # IP nahi hai, to hostname treat karo (case-insensitive)
                self.allowed_hostnames.add(host.lower())

    def _extract_host(self, target: str) -> str:
        """URL, host:port, ya bare host/IP se sirf hostname nikaalo."""
        if "://" in target:
            return urlparse(target).hostname or target
        # "localhost:3000" jaisa format bhi handle karo
        return target.split(":")[0].split("/")[0]

    def is_allowed(self, target: str) -> bool:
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
