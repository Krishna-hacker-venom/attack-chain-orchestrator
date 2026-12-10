"""
app/services/bypass.py

Standalone WAF/filter bypass suggestion library (spec Module 6). Deterministic,
offline lookup of well-known evasion techniques per vulnerability class — useful
when a chain step is blocked and the analyst needs ideas. No LLM required.

These are generic, publicly-documented techniques for authorized testing; the
engine never fires them itself — it just suggests them to the operator.
"""

from typing import Optional

WAF_BYPASS_LIBRARY: dict[str, list[str]] = {
    "sqli": [
        "Inline comments to break keywords: UN/**/ION SE/**/LECT",
        "Case variation / mixed case: SeLeCt",
        "Whitespace alternatives: tab/newline/%0a, /**/ instead of space (sqlmap --tamper=space2comment)",
        "Encoding: URL-encode, double URL-encode, or hex-encode payload",
        "Logic equivalents: OR 1=1 -> OR 2>1, AND sleep() -> time-based variants",
    ],
    "xss": [
        "Event handlers without script tags: <img src=x onerror=alert(1)>",
        "Case & tag mutation: <ScRiPt>, <svg/onload=...>",
        "Attribute breakout + encoding: HTML entities, unicode escapes",
        "Alternate vectors: <details open ontoggle=...>, javascript: URIs",
        "Split/obfuscate the payload across parameters or via DOM sinks",
    ],
    "lfi": [
        "Path traversal encodings: ..%2f, ..%252f (double), ....//",
        "Null byte / extension tricks on legacy stacks",
        "PHP wrappers: php://filter/convert.base64-encode/resource=",
        "Absolute paths and /proc/self/environ style targets",
    ],
    "rce": [
        "Command separators: ;, &&, |, %0a, $(...) , backticks",
        "Whitespace bypass: ${IFS}, <, brace expansion",
        "Quoting/concatenation: w'h'o'am'i, base64 -d | sh",
        "Environment/indirection: using $PATH lookups, wildcards",
    ],
    "generic": [
        "Change HTTP method (GET<->POST), add/alter Content-Type",
        "Header tricks: X-Forwarded-For, X-Original-URL, X-Rewrite-URL",
        "Case/encoding of the path; add trailing bytes (%00, ;, /.)",
        "Rotate User-Agent / add benign params to dilute signatures",
        "Chunked transfer-encoding or param pollution (dup params)",
    ],
}

# Map common finding tags/words to a bypass category.
_CATEGORY_ALIASES = {
    "sqli": "sqli", "sql": "sqli", "injection": "sqli",
    "xss": "xss", "cross site scripting": "xss", "cross-site": "xss",
    "lfi": "lfi", "traversal": "lfi", "path": "lfi",
    "rce": "rce", "command": "rce", "cmdi": "rce", "ssti": "rce",
}


def _normalise_category(value: str) -> str:
    v = (value or "").lower()
    for alias, cat in _CATEGORY_ALIASES.items():
        if alias in v:
            return cat
    return "generic"


def suggest_waf_bypass(category: Optional[str] = None,
                       detail: Optional[str] = None) -> dict:
    """Return bypass techniques for a vulnerability class.

    category: e.g. "sqli", "xss", "lfi", "rce" (or a free-form hint like a tool
    name / finding tag; it is normalised). detail: optional context string also
    scanned for a class hint.
    """
    cat = _normalise_category(category or detail or "generic")
    techniques = WAF_BYPASS_LIBRARY.get(cat, WAF_BYPASS_LIBRARY["generic"])
    return {
        "category": cat,
        "techniques": techniques,
        "note": "Generic techniques for authorized testing; apply within program scope/rules.",
    }
