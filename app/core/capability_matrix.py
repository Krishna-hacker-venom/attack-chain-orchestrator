"""
app/core/capability_matrix.py

MITRE ATT&CK-style 3-tier capability matrix (Tactic -> Technique -> Tool) for the
chain planner. Grounds the LLM's tool/technique suggestions in the tools this
platform actually has, instead of free-form invention.

`matrix_as_prompt_context()` renders a compact text block injected into the
planner's system prompt; `lookup_by_tactic()` / `tools_available()` are helpers.
"""

from typing import Optional

# Each entry: tactic (ATT&CK), technique, MITRE technique id, tools we HAVE wired,
# and tools that are planned/unavailable (so the LLM knows what not to lean on).
CAPABILITY_MATRIX: list[dict] = [
    {
        "tactic": "Reconnaissance",
        "technique": "Active Scanning / Service Discovery",
        "mitre_id": "T1595",
        "available_tools": ["nmap", "httpx", "subfinder"],
        "future_tools": ["masscan", "katana", "whatweb"],
    },
    {
        "tactic": "Discovery",
        "technique": "Web/App vulnerability discovery",
        "mitre_id": "T1046",
        "available_tools": ["nuclei", "nikto", "zap", "testssl"],
        "future_tools": ["schemathesis"],
    },
    {
        "tactic": "Initial Access",
        "technique": "Exploit Public-Facing Application (Injection)",
        "mitre_id": "T1190",
        "available_tools": ["sqlmap"],
        "future_tools": ["commix", "xsstrike"],
    },
    {
        "tactic": "Initial Access",
        "technique": "Broken Object Level Authorization (IDOR/BOLA)",
        "mitre_id": "T1190",
        "available_tools": ["authz_idor"],
        "future_tools": [],
    },
    {
        "tactic": "Credential Access",
        "technique": "Weak/Default credentials & auth flaws",
        "mitre_id": "T1110",
        "available_tools": ["nuclei"],
        "future_tools": ["hydra"],
    },
    {
        "tactic": "Collection",
        "technique": "Data from the application (retrieval/probe)",
        "mitre_id": "T1213",
        "available_tools": ["httpx"],
        "future_tools": [],
    },
]


def tools_available() -> list[str]:
    seen: list[str] = []
    for row in CAPABILITY_MATRIX:
        for t in row["available_tools"]:
            if t not in seen:
                seen.append(t)
    return seen


def lookup_by_tactic(tactic: str) -> list[dict]:
    tl = tactic.lower()
    return [r for r in CAPABILITY_MATRIX if r["tactic"].lower() == tl]


def matrix_as_prompt_context() -> str:
    """Compact text block for the LLM system prompt."""
    lines = ["CAPABILITY MATRIX (Tactic -> Technique [MITRE] -> tools you MAY suggest):"]
    for r in CAPABILITY_MATRIX:
        tools = ", ".join(r["available_tools"]) or "none"
        lines.append(f"- {r['tactic']} -> {r['technique']} [{r['mitre_id']}]: {tools}")
    lines.append(
        "Prefer the tools listed above (they are actually wired into this platform). "
        "If no listed tool fits a step, say so in the step's 'tool' as a manual action "
        "rather than inventing an unavailable tool."
    )
    return "\n".join(lines)
