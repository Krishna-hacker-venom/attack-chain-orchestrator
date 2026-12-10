"""OWASP Top 10 (2021) classifier for ZAP + Nuclei findings.
Priority: CWE id -> tags/template-id -> alert-name keywords -> Unclassified.
"""
import re

OWASP_2021 = {
    "A01": "A01:2021 - Broken Access Control",
    "A02": "A02:2021 - Cryptographic Failures",
    "A03": "A03:2021 - Injection",
    "A04": "A04:2021 - Insecure Design",
    "A05": "A05:2021 - Security Misconfiguration",
    "A06": "A06:2021 - Vulnerable and Outdated Components",
    "A07": "A07:2021 - Identification and Authentication Failures",
    "A08": "A08:2021 - Software and Data Integrity Failures",
    "A09": "A09:2021 - Security Logging and Monitoring Failures",
    "A10": "A10:2021 - Server-Side Request Forgery",
}
UNCLASSIFIED = "Unclassified"

_CWE_GROUPS = {
    "A01": [22, 23, 35, 59, 200, 201, 219, 264, 275, 284, 285, 352, 359, 377,
            425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706,
            862, 863, 913, 922, 1275],
    "A02": [261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329,
            330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760,
            780, 818, 916],
    "A03": [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95,
            96, 97, 98, 99, 100, 113, 116, 138, 184, 470, 471, 564, 610, 643,
            644, 652, 917],
    "A04": [73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313,
            316, 419, 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598,
            602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021,
            1173],
    "A05": [2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614,
            756, 776, 942, 1004, 1032, 1174],
    "A06": [937, 1035, 1104],
    "A07": [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307,
            346, 384, 521, 613, 620, 640, 798, 940, 1216],
    "A08": [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    "A09": [117, 223, 532, 778],
    "A10": [918],
}
CWE_TO_OWASP = {}
for _k, _ids in _CWE_GROUPS.items():
    for _i in _ids:
        CWE_TO_OWASP.setdefault(_i, _k)

# Nuclei tags / template-id fragments
_TAG_MAP = [
    ("A10", ["ssrf"]),
    ("A03", ["sqli", "xss", "rce", "injection", "ssti", "xxe", "cmdi", "lfi-inj"]),
    ("A01", ["lfi", "traversal", "idor", "redirect", "csrf", "exposure", "disclosure"]),
    ("A07", ["default-login", "default-logins", "auth-bypass", "weak-credentials", "jwt"]),
    ("A02", ["ssl", "tls", "weak-cipher", "cleartext"]),
    ("A06", ["cve", "eol", "outdated", "unmaintained"]),
    ("A08", ["deserialization", "supply-chain"]),
    ("A05", ["misconfig", "misconfiguration", "takeover", "cors", "headers",
             "debug", "panel", "config", "cloud"]),
]
# ZAP alert name keywords
_NAME_MAP = [
    ("A03", r"sql injection|cross.site scripting|xss|command injection|xxe|ssti|code injection"),
    ("A10", r"server.side request forgery|ssrf"),
    ("A01", r"path traversal|csrf|anti-csrf|directory browsing|idor|open redirect|forbidden|information disclosure"),
    ("A02", r"cookie without secure|ssl|tls|insecure transport|hsts|cleartext"),
    ("A05", r"missing anti-clickjacking|x-frame-options|content security policy|x-content-type|cors|server leaks|misconfig|debug"),
    ("A06", r"vulnerable js library|outdated|end.of.life"),
    ("A07", r"weak authentication|session id|default credential|brute force"),
    ("A08", r"deserializ|integrity|subresource integrity"),
]

def _cwe_ints(cwe):
    if cwe is None:
        return []
    items = cwe if isinstance(cwe, (list, tuple)) else [cwe]
    out = []
    for c in items:
        m = re.search(r"\d+", str(c))
        if m and int(m.group()) > 0:
            out.append(int(m.group()))
    return out

def classify(finding: dict) -> str:
    """finding keys used (all optional): cwe / cweid / cwe_id, tags, template_id, name/alert."""
    for c in _cwe_ints(finding.get("cwe") or finding.get("cweid") or finding.get("cwe_id")):
        if c in CWE_TO_OWASP:
            return OWASP_2021[CWE_TO_OWASP[c]]

    tags = finding.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    haystack = [t.lower() for t in tags] + [str(finding.get("template_id", "")).lower()]
    for key, needles in _TAG_MAP:
        if any(n in h for n in needles for h in haystack):
            return OWASP_2021[key]

    name = str(finding.get("name") or finding.get("alert") or "").lower()
    for key, pattern in _NAME_MAP:
        if re.search(pattern, name):
            return OWASP_2021[key]
    return UNCLASSIFIED


# --- OWASP API Security Top 10 (2023) ----------------------------------------
OWASP_API_2023 = {
    "API1": "API1:2023 - Broken Object Level Authorization",
    "API2": "API2:2023 - Broken Authentication",
    "API3": "API3:2023 - Broken Object Property Level Authorization",
    "API4": "API4:2023 - Unrestricted Resource Consumption",
    "API5": "API5:2023 - Broken Function Level Authorization",
    "API6": "API6:2023 - Unrestricted Access to Sensitive Business Flows",
    "API7": "API7:2023 - Server Side Request Forgery",
    "API8": "API8:2023 - Security Misconfiguration",
    "API9": "API9:2023 - Improper Inventory Management",
    "API10": "API10:2023 - Unsafe Consumption of APIs",
}

_API_TAG_MAP = [
    ("API1", ["idor", "bola", "object level", "object-level"]),
    ("API7", ["ssrf"]),
    ("API2", ["auth-bypass", "jwt", "weak-credentials", "default-login", "broken auth", "session"]),
    ("API5", ["function level", "function-level", "privilege", "admin", "forced browsing"]),
    ("API3", ["mass assignment", "mass-assignment", "bopla", "excessive data", "property"]),
    ("API4", ["rate", "resource consumption", "no rate limit", "dos", "flood"]),
    ("API6", ["business flow", "business-flow", "workflow abuse"]),
    ("API9", ["inventory", "outdated", "deprecated", "version", "shadow api", "undocumented"]),
    ("API10", ["unsafe consumption", "third party", "third-party", "upstream"]),
    ("API8", ["misconfig", "misconfiguration", "cors", "headers", "debug", "config"]),
]
_API_NAME_MAP = [
    ("API1", r"idor|bola|object level authorization|access another"),
    ("API7", r"server.side request forgery|ssrf"),
    ("API2", r"broken auth|jwt|default credential|weak authentication|session fixation"),
    ("API5", r"function level authorization|privilege escalation|admin endpoint"),
    ("API3", r"mass assignment|excessive data exposure|property level"),
    ("API4", r"rate limit|resource consumption|unrestricted"),
    ("API8", r"misconfig|cors|security header|debug mode"),
    ("API9", r"improper inventory|deprecated api|undocumented endpoint"),
]


def classify_api(finding: dict) -> str:
    """Classify a finding against the OWASP API Security Top 10 (2023).
    Returns an API category or UNCLASSIFIED. Complements classify() (Web Top 10)."""
    tags = finding.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    haystack = [t.lower() for t in tags] + [str(finding.get("template_id", "")).lower()]
    for key, needles in _API_TAG_MAP:
        if any(n in h for n in needles for h in haystack):
            return OWASP_API_2023[key]
    name = str(finding.get("name") or finding.get("alert") or "").lower()
    for key, pattern in _API_NAME_MAP:
        if re.search(pattern, name):
            return OWASP_API_2023[key]
    return UNCLASSIFIED
