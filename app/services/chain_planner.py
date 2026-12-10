import os
import uuid
import yaml
from openai import OpenAI
from pydantic import BaseModel, ValidationError
from typing import List, Optional
from dotenv import load_dotenv

load_dotenv()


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


class ChainPlanner:
    def __init__(self):
        # Groq ke liye OpenAI client use kar rahe hain
        api_key = os.getenv("GROQ_API_KEY")
        if not api_key:
            raise ValueError("GROQ_API_KEY .env file mein nahi mili!")

        self.client = OpenAI(
            base_url="https://api.groq.com/openai/v1",
            api_key=api_key
        )
        # Groq par available fast aur capable free model
        self.model_name = "openai/gpt-oss-20b"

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
                    {"role": "system", "content": "You are an offensive security expert that outputs JSON."},
                    {"role": "user", "content": prompt}
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
                max_completion_tokens=4096,   # prevent truncated/incomplete JSON
                reasoning_effort="low",       # keep reasoning light, saves tokens
                extra_body={
                    # Groq-specific param, NOT part of OpenAI's official SDK schema.
                    # Must go through extra_body or the SDK rejects the kwarg
                    # before the request is even sent.
                    "reasoning_format": "parsed"
                },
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
                    {"role": "system", "content": "You are an offensive security expert that outputs JSON."},
                    {"role": "user", "content": prompt}
                ],
                response_format={"type": "json_object"},
                temperature=0.3,
                max_completion_tokens=4096,
                reasoning_effort="low",
                extra_body={"reasoning_format": "parsed"},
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
