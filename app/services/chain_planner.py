import os
import uuid
import yaml
from openai import OpenAI
from pydantic import BaseModel, ValidationError
from typing import List, Optional
from dotenv import load_dotenv

try:
    from app.core.config import settings as _settings
except Exception:  # config import issues shouldn't hard-crash the planner module
    _settings = None

from app.core.capability_matrix import matrix_as_prompt_context

load_dotenv()


def _is_local_llm(base_url: str) -> bool:
    """True if the LLM endpoint is on this machine / a private network, so sending
    findings to it does not leak them to a third party."""
    import ipaddress
    from urllib.parse import urlparse

    host = (urlparse(base_url).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", ""}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


class ChainStep(BaseModel):
    step_number: int
    action: str
    tool_suggested: str
    reason: str
    tool: Optional[str] = None
    payload: Optional[str] = None
    expected_output: Optional[str] = None
    success_criteria: Optional[str] = None
    bypass_technique: Optional[str] = None
    dependency: Optional[str] = None
    status: str = "PENDING"


class ChainResponse(BaseModel):
    target: str
    chain_id: Optional[str] = None
    objective: Optional[str] = None
    confidence: str = "HYPOTHESIS"
    steps: List[ChainStep]

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.model_dump(), sort_keys=False, allow_unicode=True)

    def to_hypothesis_envelope(self, evidence_ids: Optional[List] = None) -> dict:
        """Spec Section 5.4 (Hallucination Control): wrap the plan in the exact
        contract the spec mandates, making it explicit that the model only ever
        proposes a hypothesis that a human must validate — it never self-confirms.

            {
              "ai_hypothesis": <objective / what the model thinks is exploitable>,
              "confidence": "HYPOTHESIS",      # never "CONFIRMED" from the model
              "evidence_ids": [...],           # findings/evidence the plan is grounded in
              "validation_required": true,     # always — a human validates
              "suggested_chain": {...}         # the structured, ordered steps
            }
        """
        return {
            "ai_hypothesis": self.objective or "Potential multi-step attack path",
            "confidence": self.confidence or "HYPOTHESIS",
            "evidence_ids": list(evidence_ids or []),
            "validation_required": True,
            "suggested_chain": self.model_dump(),
        }


# Free-text ChainStep fields that could carry a hallucinated CVE id from the LLM.
_CVE_SCRUB_FIELDS = ("action", "payload", "expected_output", "success_criteria",
                     "bypass_technique", "reason")


def scrub_chain_cves(chain: "ChainResponse", valid_ids) -> "ChainResponse":
    """Anti-hallucination guard for the PLANNER output (the chain planner used to cite
    CVE ids the LLM invented, e.g. a fake Log4Shell from the words "outdated Java").
    Replace every CVE id in the chain's free text that is NOT in the target's REAL
    looked-up set with a visible marker, so a fabricated CVE can never reach the saved
    chain or the report. Mutates in place and returns the chain. An empty/None
    valid_ids means nothing is verified -> strip every cited CVE (safe + conservative).
    """
    from app.services.correlation import filter_hallucinated_cves
    ids = set(valid_ids or ())
    if chain is None:
        return chain
    if getattr(chain, "objective", None):
        chain.objective = filter_hallucinated_cves(chain.objective, ids)
    for st in (chain.steps or []):
        for fld in _CVE_SCRUB_FIELDS:
            val = getattr(st, fld, None)
            if val:
                setattr(st, fld, filter_hallucinated_cves(val, ids))
    return chain


class ChainPlanner:
    def __init__(self):
        # Provider config: LLM_* settings, warna GROQ_API_KEY / Groq defaults fallback.
        base_url = (getattr(_settings, "llm_base_url", None) if _settings else None) \
            or os.getenv("LLM_BASE_URL") or "https://api.groq.com/openai/v1"
        model = (getattr(_settings, "llm_model", None) if _settings else None) \
            or os.getenv("LLM_MODEL") or "openai/gpt-oss-20b"
        api_key = (
            (getattr(_settings, "llm_api_key", "") if _settings else "")
            or os.getenv("LLM_API_KEY")
            or (getattr(_settings, "groq_api_key", "") if _settings else "")
            or os.getenv("GROQ_API_KEY")
        )
        if not api_key:
            raise ValueError(
                "LLM API key nahi mili. .env mein LLM_API_KEY (ya GROQ_API_KEY) set karo."
            )

        # Data-egress boundary: scan findings are sent to this LLM to plan the chain.
        # If the operator forbids external LLMs, refuse a non-local endpoint rather
        # than silently shipping findings to a third party (e.g. Groq).
        allow_external = getattr(_settings, "allow_external_llm", True) if _settings else True
        if not allow_external and not _is_local_llm(base_url):
            raise ValueError(
                "ALLOW_EXTERNAL_LLM=false, lekin LLM_BASE_URL ek third-party host par "
                f"point kar raha hai ({base_url}). Findings is machine se bahar jaayenge. "
                "Ya to LLM_BASE_URL ko local/self-hosted model par set karo "
                "(e.g. http://127.0.0.1:11434/v1), ya ALLOW_EXTERNAL_LLM=true karke "
                "provider ko bhejna explicitly allow karo."
            )

        self.client = OpenAI(base_url=base_url, api_key=api_key)
        self.model_name = model
        self.base_url = base_url
        # reasoning_effort / reasoning_format sirf Groq ke OpenAI-compat endpoint par
        # valid hain; baaki providers (OpenAI, OpenRouter, local) inhe reject karte hain.
        self._is_groq = "groq.com" in base_url

    def _provider_extra_kwargs(self) -> dict:
        """Groq-specific request kwargs, sirf Groq endpoint par; warna khaali."""
        if not self._is_groq:
            return {}
        return {
            "reasoning_effort": "low",
            "extra_body": {"reasoning_format": "parsed"},
        }

    def generate_chain(self, target: str, scan_findings: List[dict]) -> ChainResponse:
        findings_text = ""
        for f in scan_findings:
            if "error" in f:
                continue
            findings_text += f"Port {f.get('port')} is open running {f.get('service')}.\n"

        if not findings_text:
            findings_text = "No open ports found."

        prompt = f"""
        You are an offensive security expert. I have scanned target {target} and found the following open services:

        {findings_text}

        Based on this, generate a logical multi-step attack chain.
        For each step, suggest a tool (e.g., Hydra, Nuclei, ZAP) and explain the reason.

        IMPORTANT: You MUST respond with a JSON object that exactly matches this structure (do not wrap it in another object):
        {{
            "target": "{target}",
            "objective": "Short description of what this chain tries to achieve",
            "steps": [
                {{
                    "step_number": 1,
                    "action": "Description of the action",
                    "tool_suggested": "Name of the tool",
                    "tool": "Same as tool_suggested",
                    "payload": "Exact payload/parameter to use, or null if not applicable",
                    "expected_output": "What a vulnerable target would return",
                    "success_criteria": "A concrete, checkable condition for success",
                    "bypass_technique": "WAF/firewall bypass idea if relevant, else null",
                    "dependency": "e.g. 'step_1' if this step depends on an earlier one, else null",
                    "reason": "Why this step is necessary"
                }}
            ]
        }}
        """

        content = None
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": "You are an offensive security expert that outputs JSON.\n\n" + matrix_as_prompt_context()},
                    {"role": "user", "content": prompt}
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
                max_completion_tokens=4096,   # prevent truncated/incomplete JSON
                **self._provider_extra_kwargs(),
            )

            content = response.choices[0].message.content
            if not content:
                raise ValueError("Groq ne khaali response bheja (content is None/empty).")

            # Fallback: agar model fir bhi ```json ... ``` fences mein wrap kare
            cleaned = content.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.strip("`")
                if cleaned.lower().startswith("json"):
                    cleaned = cleaned[4:].strip()

            parsed = ChainResponse.model_validate_json(cleaned)
            parsed.chain_id = parsed.chain_id or str(uuid.uuid4())
            for st in parsed.steps:
                if not st.tool:
                    st.tool = st.tool_suggested
            return parsed

        except ValidationError as ve:
            print(f"\n❌ JSON SCHEMA MISMATCH: {ve}\nRAW CONTENT: {content!r}\n")
            return ChainResponse(
                target=target,
                steps=[ChainStep(
                    step_number=1,
                    action="AI Generation Failed - Schema Mismatch",
                    tool_suggested="Check Terminal Logs",
                    reason=str(ve)
                )]
            )
        except Exception as e:
            print(f"\n❌ GROQ AI ERROR: {str(e)}\n")
            return ChainResponse(
                target=target,
                steps=[ChainStep(
                    step_number=1,
                    action="AI Generation Failed",
                    tool_suggested="Check Terminal Logs",
                    reason=str(e)
                )]
            )
    def generate_chain_from_web_findings(self, target: str, findings: List[dict]) -> ChainResponse:
        """
        ZAP/web-scan findings (alert_name, risk, url, param) se attack chain banata hai.
        generate_chain se alag hai kyunki input format alag hai (web vulnerabilities, not ports).
        """
        findings_text = ""
        for f in findings:
            urls = ", ".join(f.get("affected_urls", [f.get("url", "")])[:3])
            findings_text += (
                f"- [{f.get('risk')}] {f.get('alert_name', f.get('name'))} "
                f"(param: {f.get('param') or 'N/A'}) @ {urls}\n"
            )

        if not findings_text:
            findings_text = "No significant web vulnerabilities found."

        prompt = f"""
        You are an offensive security expert. I have run an OWASP ZAP scan on target {target}
        and found the following web vulnerabilities:

        {findings_text}

        Based on this, generate a logical multi-step attack chain.
        For each step, suggest a tool (e.g., SQLMap, Nuclei, Burp Suite, custom script) and explain the reason.

        IMPORTANT: You MUST respond with a JSON object that exactly matches this structure (do not wrap it in another object):
        {{
            "target": "{target}",
            "objective": "Short description of what this chain tries to achieve",
            "steps": [
                {{
                    "step_number": 1,
                    "action": "Description of the action",
                    "tool_suggested": "Name of the tool",
                    "tool": "Same as tool_suggested",
                    "payload": "Exact payload/parameter to use, or null if not applicable",
                    "expected_output": "What a vulnerable target would return",
                    "success_criteria": "A concrete, checkable condition for success",
                    "bypass_technique": "WAF/firewall bypass idea if relevant, else null",
                    "dependency": "e.g. 'step_1' if this step depends on an earlier one, else null",
                    "reason": "Why this step is necessary"
                }}
            ]
        }}
        """

        content = None
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": "You are an offensive security expert that outputs JSON.\n\n" + matrix_as_prompt_context()},
                    {"role": "user", "content": prompt}
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
                max_completion_tokens=4096,
                **self._provider_extra_kwargs(),
            )

            content = response.choices[0].message.content
            if not content:
                raise ValueError("Groq ne khaali response bheja (content is None/empty).")

            cleaned = content.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.strip("`")
                if cleaned.lower().startswith("json"):
                    cleaned = cleaned[4:].strip()

            parsed = ChainResponse.model_validate_json(cleaned)
            parsed.chain_id = parsed.chain_id or str(uuid.uuid4())
            for st in parsed.steps:
                if not st.tool:
                    st.tool = st.tool_suggested
            return parsed

        except ValidationError as ve:
            print(f"\n❌ JSON SCHEMA MISMATCH: {ve}\nRAW CONTENT: {content!r}\n")
            return ChainResponse(
                target=target,
                steps=[ChainStep(
                    step_number=1,
                    action="AI Generation Failed - Schema Mismatch",
                    tool_suggested="Check Terminal Logs",
                    reason=str(ve)
                )]
            )
        except Exception as e:
            print(f"\n❌ GROQ AI ERROR: {str(e)}\n")
            return ChainResponse(
                target=target,
                steps=[ChainStep(
                    step_number=1,
                    action="AI Generation Failed",
                    tool_suggested="Check Terminal Logs",
                    reason=str(e)
                )]
            )

    # ------------------------------------------------------------------ #
    def _run_prompt(self, target: str, prompt: str) -> "ChainResponse":
        """Shared LLM call + parse + fallback (used by replan_chain)."""
        content = None
        try:
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": "You are an offensive security expert that outputs JSON.\n\n" + matrix_as_prompt_context()},
                    {"role": "user", "content": prompt},
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
                max_completion_tokens=4096,
                **self._provider_extra_kwargs(),
            )
            content = response.choices[0].message.content
            if not content:
                raise ValueError("Groq ne khaali response bheja.")
            cleaned = content.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.strip("`")
                if cleaned.lower().startswith("json"):
                    cleaned = cleaned[4:].strip()
            parsed = ChainResponse.model_validate_json(cleaned)
            parsed.chain_id = parsed.chain_id or str(uuid.uuid4())
            for st in parsed.steps:
                if not st.tool:
                    st.tool = st.tool_suggested
            return parsed
        except Exception as e:
            print(f"\n❌ REPLAN ERROR: {e}\nRAW: {content!r}\n")
            return ChainResponse(
                target=target,
                steps=[ChainStep(step_number=1, action="Replan Failed",
                                 tool_suggested="Check Terminal Logs", reason=str(e))],
            )

    def replan_chain(self, target: str, previous_steps: list, failed_steps: list) -> "ChainResponse":
        """Regenerate a chain that avoids the approaches that FAILED during execution.

        previous_steps: list of dicts ({step_number, action, tool, status, reason}).
        failed_steps: step_numbers that failed, so the LLM proposes alternatives.
        """
        prior_text = ""
        for s in previous_steps:
            mark = " <== FAILED" if s.get("step_number") in failed_steps else ""
            prior_text += (f"- step {s.get('step_number')}: {s.get('action')} "
                           f"(tool: {s.get('tool')}, status: {s.get('status')}){mark}\n")

        prompt = f"""
        You previously proposed this attack chain against {target}, but some steps FAILED
        during execution:

        {prior_text}

        Generate a REVISED multi-step attack chain that achieves the same objective while
        AVOIDING the failed approaches above. Propose alternative tools/techniques for the
        failed steps; keep the steps that worked.

        Respond with a JSON object exactly matching this structure:
        {{
            "target": "{target}",
            "objective": "Revised objective",
            "steps": [
                {{"step_number": 1, "action": "...", "tool_suggested": "...", "tool": "...",
                  "payload": "... or null", "expected_output": "...", "success_criteria": "...",
                  "bypass_technique": "... or null", "dependency": "... or null", "reason": "..."}}
            ]
        }}
        """
        return self._run_prompt(target, prompt)
