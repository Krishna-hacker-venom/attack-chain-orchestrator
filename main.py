import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
import os as _os
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy import select, func
import uuid

from app.core.config import settings
from app.core.database import engine, get_db
from app.models.finding import Base, Finding, CandidateFinding, FindingStatus, Severity
from app.models.chain import AttackChain, AttackChainStep, ChainStatus, StepStatus
from app.models.artifacts import Evidence, PocScript
from app.models.engagement import Project, ScopeAsset, Authorization, ToolExecution
from app.core.owasp import classify
from app.core.scope_guard import ScopeGuard
from app.core.scope_guard import RateLimiter, ScanWindowGuard, generate_signed_snapshot
from app.models.audit import AuditLog
from app.tools.nmap_adapter import NmapAdapter

from app.services.chain_planner import ChainPlanner
from app.services.chain_persistence import save_chain_to_db
from app.services.finding_correlator import correlate_and_filter
from app.services.zap_adapter import ZapAdapter



@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


app = FastAPI(title="Attack Chain Orchestrator", lifespan=lifespan)

# Engagement scope comes from config (ENGAGEMENT_SCOPE), defaulting to the local lab.
TEST_SCOPE = [s.strip() for s in settings.engagement_scope.split(",") if s.strip()] \
    or ["127.0.0.1/32", "localhost"]
scope_guard = ScopeGuard(TEST_SCOPE)
rate_limiter = RateLimiter(max_calls=10, window_seconds=60)
scan_window = ScanWindowGuard(0, 24)  # 24x7 by default
nmap = NmapAdapter(scope_guard)
zap_adapter = ZapAdapter()

# Background task ke liye apna session maker (request-scoped Depends(get_db)
# background task ke andar kaam nahi karega, kyunki request khatam hone ke
# saath wo session close ho jaati hai)
async_session_maker = async_sessionmaker(engine, expire_on_commit=False)

# In-memory scan status tracker (production mein isko DB/Redis mein daalna behtar hoga)
scan_status_store: dict = {}


@app.get("/health")
async def health():
    from app.core.engagement import describe
    return {"status": "ok", "engagement": describe(), "scope": TEST_SCOPE}


@app.post("/scan/nmap")
async def run_nmap_and_save(target: str, ports: str = "22,80,443,8080", db: AsyncSession = Depends(get_db)):
    findings_data = nmap.execute(target, ports)

    saved = []
    for data in findings_data:
        if "error" in data:
            continue
        finding = Finding(
            host=data["host"],
            port=data["port"],
            protocol=data["protocol"],
            service=data["service"]
        )
        db.add(finding)
        saved.append(finding)

    await db.flush()
    return {"saved_count": len(saved), "target": target}


@app.get("/findings")
async def list_findings(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Finding))
    return result.scalars().all()


@app.post("/scan/nmap/chain")
async def run_nmap_and_generate_chain(target: str, ports: str = "22,80,443,8080"):
    findings_data = nmap.execute(target, ports)
    planner = ChainPlanner()
    chain = planner.generate_chain(target, findings_data)
    return chain


# ─────────────────────────────────────────────
# ZAP scan pipeline
# ─────────────────────────────────────────────

@app.post("/scan/zap/full")
async def trigger_zap_scan(target: str, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)):
    scope_guard.validate_or_raise(target)

    if not scan_window.check_scan_window():
        db.add(AuditLog(event_type="SCAN_WINDOW", target=target, tool_name="zap",
                         result="REJECTED", reason="Outside allowed scan window"))
        await db.commit()
        raise HTTPException(status_code=403, detail="Scanning is not allowed at this time.")

    if not rate_limiter.allow("zap", target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name="zap",
                         result="REJECTED", reason="Rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded for this target.")

    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="zap",
                     result="ALLOWED", reason="Passed scope, rate-limit, and scan-window checks"))
    await db.commit()

    scan_id = str(uuid.uuid4())
    scan_status_store[scan_id] = {"status": "running", "target": target}

    background_tasks.add_task(run_zap_scan_pipeline, scan_id, target)
    return {"scan_id": scan_id, "status": "started", "target": target}


@app.get("/scan/zap/{scan_id}")
async def get_zap_scan_status(scan_id: str):
    result = scan_status_store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="scan_id not found")
    return result


async def run_zap_scan_pipeline(scan_id: str, target: str):
    try:
        # ZapAdapter sync hai, FastAPI BackgroundTasks ise threadpool mein chalata hai
        # raw = zap_adapter.run_full_scan(target)
        raw = await asyncio.to_thread(zap_adapter.run_full_scan, target)
        print(f"[{scan_id}] Total findings: {len(raw)}")

        result = correlate_and_filter(raw)
        print(f"[{scan_id}] Deduped: {len(result['to_save'])}, "
              f"Chain-plan eligible: {len(result['to_chain_plan'])}")

        # DB mein save karo
        async with async_session_maker() as db:
            for f in result["to_save"]:
                cf = CandidateFinding(
                    scan_id=scan_id,
                    target=target,
                    source_tool="zap",
                    alert_name=f["name"],
                    risk=Severity(f["risk"]),
                    confidence=f.get("confidence"),
                    url=f["url"],
                    param=f.get("param"),
                    affected_urls_count=len(f.get("affected_urls", [f["url"]])),
                    raw_evidence=f.get("evidence"),
                    owasp_category=classify(f),
                    status=FindingStatus.HYPOTHESIS,
                )
                db.add(cf)
            await db.commit()

        # Sirf High/Medium ko chain planner ko bhejo
        chain = None
        if result["to_chain_plan"]:
            planner = ChainPlanner()
            chain = planner.generate_chain_from_web_findings(target, result["to_chain_plan"])
            if chain:
                async with async_session_maker() as chain_db:
                    await save_chain_to_db(chain_db, chain, target, source="zap_pipeline")
                    await chain_db.commit()

        scan_status_store[scan_id] = {
            "status": "completed",
            "target": target,
            "total_raw": len(raw),
            "deduped_count": len(result["to_save"]),
            "chain_plan_count": len(result["to_chain_plan"]),
            "chain": chain.model_dump() if chain else None,
        }

    except Exception as e:
        print(f"[{scan_id}] ERROR: {e}")
        scan_status_store[scan_id] = {"status": "failed", "target": target, "error": str(e)}


@app.get("/candidate-findings")
async def list_candidate_findings(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CandidateFinding))
    return result.scalars().all()

from pydantic import BaseModel
from typing import Optional


class ValidationUpdate(BaseModel):
    status: str  # "VALIDATED" or "REJECTED"
    note: Optional[str] = None


@app.patch("/candidate-findings/{finding_id}/validate")
async def validate_finding(finding_id: int, update: ValidationUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(CandidateFinding).where(CandidateFinding.id == finding_id))
    finding = result.scalar_one_or_none()

    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    try:
        finding.status = FindingStatus(update.status)
    except ValueError:
        raise HTTPException(status_code=400, detail="status must be VALIDATED or REJECTED")

    await db.commit()
    await db.refresh(finding)
    return finding


class ManualFindingInput(BaseModel):
    target: str
    source_tool: str = "manual"
    alert_name: str
    url: str
    risk: str
    confidence: Optional[str] = None
    param: Optional[str] = None
    raw_evidence: Optional[str] = None
    status: str = "HYPOTHESIS"


@app.post("/candidate-findings/manual")
async def add_manual_finding(finding: ManualFindingInput, db: AsyncSession = Depends(get_db)):
    cf = CandidateFinding(
        scan_id="manual",
        target=finding.target,
        source_tool=finding.source_tool,
        alert_name=finding.alert_name,
        url=finding.url,
        param=finding.param,
        risk=Severity(finding.risk),
        confidence=finding.confidence,
        affected_urls_count=1,
        raw_evidence=finding.raw_evidence,
        status=FindingStatus(finding.status),
    )
    db.add(cf)
    await db.commit()
    await db.refresh(cf)
    return cf


# --- Module 2: Recon Engine ---
from app.tools.httpx_adapter import HttpxAdapter
from app.tools.subfinder_adapter import SubfinderAdapter
from app.tools.recon_router import build_recon_router
app.include_router(build_recon_router(scope_guard, rate_limiter, get_db, HttpxAdapter(scope_guard), SubfinderAdapter(scope_guard)))


# --- Module 3: Unified Asset Map ---
from app.tools.asset_router import build_asset_router
app.include_router(build_asset_router(scope_guard, rate_limiter, get_db, nmap, HttpxAdapter(scope_guard)))


# --- Module 3b: Chain from Asset Map ---
from app.tools.chain_router import build_chain_router
import httpx as _httpx_client

async def _build_asset_map_via_http(target: str, ports: str, db):
    # Reuse /assets/map logic over loopback, taaki ek hi code path rahe
    async with _httpx_client.AsyncClient(base_url="http://127.0.0.1:8000", timeout=180) as c:
        r = await c.post("/assets/map", params={"target": target, "ports": ports})
        r.raise_for_status()
        return r.json()

app.include_router(build_chain_router(scope_guard, rate_limiter, get_db, _build_asset_map_via_http))


# --- Module 3: Nuclei (sandboxed) ---
from app.tools.nuclei_adapter import NucleiAdapter
from app.tools.nikto_adapter import NiktoAdapter
from app.tools.sqlmap_adapter import SqlmapAdapter
from app.tools.testssl_adapter import TestsslAdapter
from app.tools.katana_adapter import KatanaAdapter
nuclei = NucleiAdapter(scope_guard)
sqlmap = SqlmapAdapter(scope_guard)
testssl = TestsslAdapter(scope_guard)
katana = KatanaAdapter(scope_guard)

@app.post("/scan/nuclei")
async def run_nuclei(target: str, severity: str = "low,medium,high,critical",
                     db: AsyncSession = Depends(get_db)):
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="nuclei",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow("nuclei", target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name="nuclei",
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="nuclei", result="ALLOWED"))
    await db.commit()

    findings = await asyncio.to_thread(nuclei.execute, target, severity)

    _NUCLEI_SEVERITY_MAP = {
        "info": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.HIGH,  # Severity enum has no CRITICAL; folded into HIGH
    }
    scan_id = str(uuid.uuid4())
    for f in findings:
        cf = CandidateFinding(
            scan_id=scan_id,
            target=target,
            source_tool="nuclei",
            alert_name=f.get("name") or f.get("template_id", "unknown"),
            url=f.get("matched_at", target),
            param=None,
            risk=_NUCLEI_SEVERITY_MAP.get(str(f.get("severity", "")).lower(), Severity.INFO),
            confidence=None,
            owasp_category=classify(f),
            affected_urls_count=1,
            raw_evidence=f.get("description"),
            status=FindingStatus.HYPOTHESIS,
        )
        db.add(cf)
    await db.commit()

    return {"target": target, "scan_id": scan_id, "count": len(findings), "findings": findings}


@app.post("/scan/nikto")
async def scan_nikto(target: str, db: AsyncSession = Depends(get_db)):
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="nikto",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow("nikto", target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name="nikto",
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="nikto", result="ALLOWED"))
    await db.commit()

    adapter = NiktoAdapter()
    result = await asyncio.to_thread(adapter.execute, target)

    if not result["ok"]:
        raise HTTPException(status_code=502, detail=result.get("error") or "nikto scan failed")

    scan_id = str(uuid.uuid4())
    saved = []
    for finding in result["findings"]:
        cf = CandidateFinding(
            scan_id=scan_id,
            target=target,
            source_tool="nikto",
            alert_name=finding["id"],
            url=finding["url"],
            param=None,
            risk=Severity.INFO,
            confidence=None,
            owasp_category=classify({
                "tags": finding["tags"],
                "name": finding["message"],
            }),
            affected_urls_count=1,
            raw_evidence=finding["message"],
        )
        db.add(cf)
        saved.append(cf)

    await db.commit()
    return {
        "target": target,
        "findings_saved": len(saved),
        "raw_stdout_excerpt": result["raw_stdout"][:2000],
    }


@app.post("/scan/sqlmap")
async def scan_sqlmap(target: str, db: AsyncSession = Depends(get_db)):
    """SQLMap DETECTION-only scan (--level=1 --risk=1, no dump/shell).
    target: full URL with a query parameter, e.g. http://host/rest/products/search?q=test"""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="sqlmap",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow("sqlmap", target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name="sqlmap",
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="sqlmap", result="ALLOWED"))
    await db.commit()

    findings = await asyncio.to_thread(sqlmap.execute, target)

    # Adapter signals a sandbox-level failure as a single {"error": ...} entry.
    if findings and findings[0].get("error"):
        raise HTTPException(status_code=502, detail=findings[0]["error"])

    scan_id = str(uuid.uuid4())
    saved = []
    for f in findings:
        evidence = "; ".join(
            part for part in (
                f.get("injection_type"),
                f.get("title"),
                f.get("payload"),
            ) if part
        )
        cf = CandidateFinding(
            scan_id=scan_id,
            target=target,
            source_tool="sqlmap",
            alert_name=f.get("name", "SQL Injection"),
            url=target,
            param=f.get("parameter"),
            risk=Severity.HIGH,
            confidence=None,
            owasp_category=classify(f),
            affected_urls_count=1,
            raw_evidence=evidence or None,
            status=FindingStatus.HYPOTHESIS,
        )
        db.add(cf)
        saved.append(cf)

    await db.commit()
    return {
        "target": target,
        "scan_id": scan_id,
        "findings_saved": len(saved),
        "findings": findings,
    }


@app.post("/scan/testssl")
async def scan_testssl(target: str, db: AsyncSession = Depends(get_db)):
    """testssl.sh TLS/SSL scan (sandboxed). Findings map to OWASP A02."""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="testssl",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow("testssl", target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name="testssl",
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="testssl", result="ALLOWED"))
    await db.commit()

    findings = await asyncio.to_thread(testssl.execute, target)
    if findings and findings[0].get("error"):
        raise HTTPException(status_code=502, detail=findings[0]["error"])

    _TESTSSL_SEV = {"low": Severity.LOW, "medium": Severity.MEDIUM,
                    "high": Severity.HIGH, "critical": Severity.HIGH, "warn": Severity.INFO}
    scan_id = str(uuid.uuid4())
    saved = 0
    for f in findings:
        db.add(CandidateFinding(
            scan_id=scan_id, target=target, source_tool="testssl",
            alert_name=f.get("name", "TLS issue"), url=f.get("url", target), param=None,
            risk=_TESTSSL_SEV.get(f.get("severity", ""), Severity.INFO), confidence=None,
            owasp_category=classify(f),  # cwe/tags -> A02
            affected_urls_count=1, raw_evidence=f.get("finding"),
            status=FindingStatus.HYPOTHESIS,
        ))
        saved += 1
    await db.commit()
    return {"target": target, "scan_id": scan_id, "findings_saved": saved, "findings": findings}


# =========================================================================
# Attack Chains: generate from stored findings, read back, and validate.
# Closes the pipeline: scanners -> candidate_findings -> planned chain
# (attack_chains + chain_steps) -> inspectable / validatable record.
# =========================================================================

# Lazy singleton so the app can still start if GROQ_API_KEY is absent;
# the key is only required the first time a chain is actually generated.
_chain_planner: Optional[ChainPlanner] = None


def _get_chain_planner() -> ChainPlanner:
    global _chain_planner
    if _chain_planner is None:
        _chain_planner = ChainPlanner()
    return _chain_planner


# Highest-risk findings first so the (token-limited) LLM prompt stays focused.
_SEVERITY_RANK = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


@app.post("/chains/generate")
async def generate_chain_from_db(target: str, limit: int = 25,
                                 db: AsyncSession = Depends(get_db)):
    """Pull this target's stored candidate_findings and plan an attack chain from
    them (via the Groq planner), persisting it to attack_chains + chain_steps."""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="chain_generate",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="chain_generate",
                    result="ALLOWED"))
    await db.commit()

    # Match the exact target and any deeper URL under it (e.g. .../search?q=).
    result = await db.execute(
        select(CandidateFinding).where(CandidateFinding.target.like(f"{target}%"))
    )
    findings = result.scalars().all()
    if not findings:
        raise HTTPException(
            status_code=404,
            detail=f"No candidate_findings stored for target starting with {target!r}. "
                   f"Run a scan (/scan/nuclei, /scan/nikto, /scan/sqlmap, ...) first.",
        )

    findings.sort(key=lambda f: _SEVERITY_RANK.get(f.risk, 9))
    web_input = [
        {
            "risk": f.risk.value if f.risk else "Informational",
            "alert_name": f.alert_name,
            "param": f.param,
            "url": f.url,
        }
        for f in findings[:limit]
    ]

    planner = _get_chain_planner()
    chain = await asyncio.to_thread(
        planner.generate_chain_from_web_findings, target, web_input
    )
    await save_chain_to_db(db, chain, target, source="db_findings")
    await db.commit()

    return {
        "target": target,
        "findings_available": len(findings),
        "findings_used": len(web_input),
        "chain_id": chain.chain_id,
        "chain": chain,
    }


@app.get("/chains")
async def list_chains(db: AsyncSession = Depends(get_db)):
    """List persisted attack chains (newest first), each with its step count."""
    result = await db.execute(select(AttackChain).order_by(AttackChain.id.desc()))
    chains = result.scalars().all()
    out = []
    for c in chains:
        count_res = await db.execute(
            select(func.count(AttackChainStep.id)).where(
                AttackChainStep.chain_id == c.chain_id
            )
        )
        out.append({
            "chain_id": c.chain_id,
            "target": c.target,
            "objective": c.objective,
            "source": c.source,
            "status": c.status.value,
            "steps": count_res.scalar() or 0,
            "created_at": c.created_at,
        })
    return out


@app.get("/chains/{chain_id}")
async def get_chain(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Full attack chain: metadata, ordered steps, and the stored YAML."""
    result = await db.execute(select(AttackChain).where(AttackChain.chain_id == chain_id))
    chain = result.scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")

    steps_res = await db.execute(
        select(AttackChainStep)
        .where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )
    steps = steps_res.scalars().all()
    return {
        "chain_id": chain.chain_id,
        "target": chain.target,
        "objective": chain.objective,
        "source": chain.source,
        "status": chain.status.value,
        "created_at": chain.created_at,
        "steps": steps,
        "raw_yaml": chain.raw_yaml,
    }


from app.services.chain_executor import ChainExecutor, VALIDATED as EXEC_VALIDATED, FAILED as EXEC_FAILED

_VERDICT_TO_STEPSTATUS = {EXEC_VALIDATED: StepStatus.VALIDATED, EXEC_FAILED: StepStatus.FAILED}


@app.post("/chains/{chain_id}/execute")
async def execute_chain(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Run a persisted chain's steps against their (scope-checked) targets via the
    sandboxed adapters, verify each against a per-tool success heuristic, and
    advance step + chain status. SKIPPED steps are left PENDING. Every step is
    re-scope-checked on its effective target before it runs."""
    result = await db.execute(select(AttackChain).where(AttackChain.chain_id == chain_id))
    chain = result.scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")

    # The chain's own target must be in scope before we execute anything.
    try:
        scope_guard.validate_or_raise(chain.target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=chain.target, tool_name="chain_execute",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Chain target out of scope: {e}")

    steps_res = await db.execute(
        select(AttackChainStep)
        .where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )
    step_rows = steps_res.scalars().all()
    step_dicts = [{
        "step_number": s.step_number,
        "tool": s.tool,
        "tool_suggested": s.tool,
        "payload": s.payload,
        "action": s.action,
        "expected_output": s.expected_output,
        "dependency": s.dependency,
    } for s in step_rows]

    executor = ChainExecutor(scope_guard)
    results = await asyncio.to_thread(executor.execute_chain, chain.target, step_dicts)

    by_number = {s.step_number: s for s in step_rows}
    report = []
    for r in results:
        row = by_number.get(r.step_number)
        new_status = _VERDICT_TO_STEPSTATUS.get(r.verdict)
        if row is not None and new_status is not None:
            row.status = new_status
        db.add(AuditLog(event_type="CHAIN_EXEC", target=r.effective_target,
                        tool_name=(r.tool or "unknown"),
                        result=r.verdict, reason=r.reason[:500]))
        # Capture evidence with a SHA-256 integrity hash (spec: evidence table).
        from app.services.poc_generator import sha256_hex, make_evidence_id
        ev_content = f"[{r.verdict}] {r.reason}" + (f" | {r.evidence}" if r.evidence else "")
        db.add(Evidence(
            evidence_id=make_evidence_id(), target=r.effective_target,
            chain_id=chain_id, step_number=r.step_number, finding_id=None,
            source_tool=r.tool, sha256=sha256_hex(ev_content), content=ev_content,
        ))
        report.append({
            "step_number": r.step_number,
            "tool": r.tool,
            "effective_target": r.effective_target,
            "verdict": r.verdict,
            "reason": r.reason,
            "evidence": r.evidence,
        })

    # Roll chain status up from the persisted step statuses.
    statuses = {s.status for s in step_rows}
    if StepStatus.FAILED in statuses:
        chain.status = ChainStatus.FAILED
    elif statuses == {StepStatus.VALIDATED}:
        chain.status = ChainStatus.VALIDATED
    else:
        chain.status = ChainStatus.HYPOTHESIS

    await db.commit()
    return {
        "chain_id": chain_id,
        "target": chain.target,
        "chain_status": chain.status.value,
        "steps_total": len(report),
        "validated": sum(1 for r in report if r["verdict"] == EXEC_VALIDATED),
        "failed": sum(1 for r in report if r["verdict"] == EXEC_FAILED),
        "skipped": sum(1 for r in report if r["verdict"] not in (EXEC_VALIDATED, EXEC_FAILED)),
        "results": report,
    }


class StepStatusUpdate(BaseModel):
    status: str  # PENDING | VALIDATED | REJECTED | FAILED


@app.patch("/chains/{chain_id}/steps/{step_number}")
async def update_chain_step(chain_id: str, step_number: int,
                            update: StepStatusUpdate,
                            db: AsyncSession = Depends(get_db)):
    """Set a step's status, then roll the chain's status up: all steps VALIDATED
    -> chain VALIDATED; any step FAILED -> chain FAILED; otherwise HYPOTHESIS."""
    try:
        new_status = StepStatus(update.status)
    except ValueError:
        allowed = ", ".join(s.value for s in StepStatus)
        raise HTTPException(status_code=400, detail=f"status must be one of: {allowed}")

    step_res = await db.execute(
        select(AttackChainStep).where(
            AttackChainStep.chain_id == chain_id,
            AttackChainStep.step_number == step_number,
        )
    )
    step = step_res.scalar_one_or_none()
    if not step:
        raise HTTPException(status_code=404, detail="Chain step not found")
    step.status = new_status

    chain_res = await db.execute(select(AttackChain).where(AttackChain.chain_id == chain_id))
    chain = chain_res.scalar_one_or_none()

    all_res = await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
    )
    all_steps = all_res.scalars().all()
    statuses = {s.status for s in all_steps}
    if chain:
        if StepStatus.FAILED in statuses:
            chain.status = ChainStatus.FAILED
        elif statuses == {StepStatus.VALIDATED}:
            chain.status = ChainStatus.VALIDATED
        else:
            chain.status = ChainStatus.HYPOTHESIS

    await db.commit()
    await db.refresh(step)
    return {
        "chain_id": chain_id,
        "step_number": step_number,
        "step_status": step.status.value,
        "chain_status": chain.status.value if chain else None,
    }


# =========================================================================
# Authorization / IDOR testing: replay one request as owner vs attacker and
# judge whether the attacker improperly accessed the owner's resource. This is
# the access-control capability (BOLA/IDOR) that automated scanners can't cover.
# =========================================================================
from app.services.authz_tester import AuthzTester, VULNERABLE as AUTHZ_VULNERABLE


class IdorTestInput(BaseModel):
    method: str = "GET"
    url: str
    owner_token: Optional[str] = None      # baseline: an identity that SHOULD have access
    attacker_token: Optional[str] = None   # the identity that should NOT
    auth_header: str = "Authorization"
    token_prefix: str = "Bearer "
    flag_regex: Optional[str] = None       # e.g. "INTIGRITI\\{[^}]+\\}"
    verify_tls: bool = True


@app.post("/authz/idor-test")
async def authz_idor_test(body: IdorTestInput, db: AsyncSession = Depends(get_db)):
    """Scope-checked IDOR/BOLA test. You provide a request and two identities;
    the engine replays and diffs. Confirmed access can be logged as a finding."""
    try:
        scope_guard.validate_or_raise(body.url)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=body.url, tool_name="authz_idor",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")

    tester = AuthzTester(scope_guard)
    try:
        result = await asyncio.to_thread(
            tester.test, body.method, body.url,
            body.owner_token, body.attacker_token,
            body.auth_header, body.token_prefix, body.flag_regex, body.verify_tls,
        )
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"authz test failed: {e}")

    db.add(AuditLog(event_type="AUTHZ_IDOR", target=body.url, tool_name="authz_idor",
                    result=result.verdict, reason=result.detail[:500]))

    # Auto-log a confirmed IDOR as a candidate finding for reporting.
    if result.verdict == AUTHZ_VULNERABLE:
        db.add(CandidateFinding(
            scan_id=str(uuid.uuid4()), target=body.url, source_tool="authz_idor",
            alert_name="IDOR / Broken Object Level Authorization",
            url=body.url, param=None, risk=Severity.HIGH, confidence=None,
            owasp_category=classify({"tags": ["idor"], "name": "Broken Access Control"}),
            affected_urls_count=1,
            raw_evidence=f"{result.detail}"
                         + (f" | flag={result.flag}" if result.flag else ""),
            status=FindingStatus.HYPOTHESIS,
        ))
    await db.commit()

    return {
        "method": result.method,
        "url": result.url,
        "owner_status": result.owner_status,
        "attacker_status": result.attacker_status,
        "verdict": result.verdict,
        "detail": result.detail,
        "flag": result.flag,
        "attacker_body_excerpt": result.attacker_body_excerpt,
    }


# =========================================================================
# Report Generator (spec Module 8): assemble a target's findings, chains and
# audit trail into a Markdown (or JSON) pentest report.
# =========================================================================
from app.services.report_generator import build_report_data, render_markdown


@app.get("/report")
async def generate_report(target: str, format: str = "markdown",
                          db: AsyncSession = Depends(get_db)):
    like = f"{target}%"
    findings = (await db.execute(
        select(CandidateFinding).where(CandidateFinding.target.like(like))
    )).scalars().all()
    findings = sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.risk, 9))

    chains = (await db.execute(
        select(AttackChain).where(AttackChain.target.like(like)).order_by(AttackChain.id.desc())
    )).scalars().all()
    steps_by_chain = {}
    for c in chains:
        steps_by_chain[c.chain_id] = (await db.execute(
            select(AttackChainStep)
            .where(AttackChainStep.chain_id == c.chain_id)
            .order_by(AttackChainStep.step_number)
        )).scalars().all()

    audits = (await db.execute(
        select(AuditLog).where(AuditLog.target.like(like))
    )).scalars().all()

    data = build_report_data(target, findings, chains, steps_by_chain, audits)
    if format == "json":
        return data
    if format == "sarif":
        from app.services.report_generator import render_sarif
        return render_sarif(data)
    return PlainTextResponse(render_markdown(data), media_type="text/markdown")


# =========================================================================
# Replan (regenerate a chain avoiding FAILED steps) + WAF bypass suggestions.
# =========================================================================
from app.services.bypass import suggest_waf_bypass


@app.post("/chains/{chain_id}/replan")
async def replan_chain_route(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Regenerate a chain that avoids the steps which FAILED during execution."""
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.chain_id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")

    steps = (await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )).scalars().all()
    prev = [{"step_number": s.step_number, "action": s.action, "tool": s.tool,
             "status": s.status.value if s.status else None, "reason": s.reason} for s in steps]
    failed = [s.step_number for s in steps if s.status == StepStatus.FAILED]

    planner = _get_chain_planner()
    new_chain = await asyncio.to_thread(planner.replan_chain, chain.target, prev, failed)
    await save_chain_to_db(db, new_chain, chain.target, source="replan")
    await db.commit()
    return {
        "original_chain_id": chain_id,
        "failed_steps": failed,
        "new_chain_id": new_chain.chain_id,
        "chain": new_chain,
    }


@app.post("/bypass/suggest")
async def bypass_suggest(category: Optional[str] = None, detail: Optional[str] = None):
    """WAF/filter bypass techniques for a vulnerability class (sqli/xss/lfi/rce/...)."""
    return suggest_waf_bypass(category, detail)


# =========================================================================
# PoC Generator (spec Module 7) + evidence retrieval.
# =========================================================================
from app.services.poc_generator import build_chain_poc, make_poc_id


@app.post("/chains/{chain_id}/poc")
async def generate_poc(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Generate a reproducible PoC writeup from a chain's steps and store it."""
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.chain_id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")
    steps = (await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )).scalars().all()

    poc = build_chain_poc(chain, steps)
    poc_id = make_poc_id()
    db.add(PocScript(poc_id=poc_id, target=chain.target, chain_id=chain_id,
                     title=poc["title"], language=poc["language"], content=poc["content"]))
    await db.commit()
    return {"poc_id": poc_id, "chain_id": chain_id, **poc}


@app.get("/poc/{poc_id}")
async def get_poc(poc_id: str, format: str = "markdown", db: AsyncSession = Depends(get_db)):
    poc = (await db.execute(
        select(PocScript).where(PocScript.poc_id == poc_id)
    )).scalar_one_or_none()
    if not poc:
        raise HTTPException(status_code=404, detail="PoC not found")
    if format == "json":
        return {"poc_id": poc.poc_id, "target": poc.target, "chain_id": poc.chain_id,
                "title": poc.title, "language": poc.language, "content": poc.content}
    return PlainTextResponse(poc.content, media_type="text/markdown")


@app.get("/evidence")
async def list_evidence(chain_id: Optional[str] = None, target: Optional[str] = None,
                        db: AsyncSession = Depends(get_db)):
    """List captured evidence (with SHA-256 hashes), filtered by chain or target."""
    q = select(Evidence)
    if chain_id:
        q = q.where(Evidence.chain_id == chain_id)
    if target:
        q = q.where(Evidence.target.like(f"{target}%"))
    rows = (await db.execute(q.order_by(Evidence.id.desc()))).scalars().all()
    return [{
        "evidence_id": e.evidence_id, "chain_id": e.chain_id, "step_number": e.step_number,
        "source_tool": e.source_tool, "sha256": e.sha256, "content": e.content,
        "created_at": e.created_at,
    } for e in rows]


# =========================================================================
# Attack graph (NetworkX) — Cytoscape-ready graph of a chain's steps.
# =========================================================================
from app.services.attack_graph import build_attack_graph, graph_summary


@app.get("/chains/{chain_id}/graph")
async def chain_graph(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Directed attack graph of a chain's steps (dependency edges), Cytoscape-ready."""
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.chain_id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")
    steps = (await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )).scalars().all()
    g = build_attack_graph(steps)
    return {"chain_id": chain_id, "target": chain.target, **graph_summary(g)}


# =========================================================================
# RAG payload repository (ChromaDB) — retrieve relevant attack payloads.
# =========================================================================
from app.services.rag_payloads import get_rag


@app.post("/rag/payloads/query")
async def rag_query(q: str, category: Optional[str] = None, n: int = 5):
    """Retrieve attack payloads relevant to a query (optionally filtered by class)."""
    return {"query": q, "category": category, "results": get_rag().query(q, category, n)}


@app.post("/rag/payloads")
async def rag_add(text: str, category: str):
    """Add a payload to the repository."""
    return {"id": get_rag().add_payload(text, category), "category": category}


# =========================================================================
# Katana recon crawler, DB-backed projects/scope/authorization, tool_executions,
# and the multi-agent orchestrator.
# =========================================================================
import time as _time


@app.post("/scan/katana")
async def scan_katana(target: str, depth: int = 2, db: AsyncSession = Depends(get_db)):
    """Katana crawl (recon) — discovers endpoints under the target."""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="katana",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow("katana", target):
        raise HTTPException(status_code=429, detail="Rate limit exceeded")

    t0 = _time.time()
    findings = await asyncio.to_thread(katana.execute, target, depth)
    err = bool(findings and findings[0].get("error"))
    db.add(ToolExecution(tool_name="katana", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=0 if err else len(findings),
                         summary=(findings[0]["error"] if err else f"{len(findings)} endpoints")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=findings[0]["error"])
    return {"target": target, "count": len(findings),
            "endpoints": [f["url"] for f in findings]}


# --- DB-backed projects / scope / authorization (spec Module 1) ---
class ProjectIn(BaseModel):
    name: str
    description: Optional[str] = None


@app.post("/projects")
async def create_project(body: ProjectIn, db: AsyncSession = Depends(get_db)):
    pid = str(uuid.uuid4())
    db.add(Project(project_id=pid, name=body.name, description=body.description))
    await db.commit()
    return {"project_id": pid, "name": body.name}


@app.get("/projects")
async def list_projects(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Project).order_by(Project.id.desc()))).scalars().all()
    return [{"project_id": p.project_id, "name": p.name, "description": p.description,
             "created_at": p.created_at} for p in rows]


class ScopeAssetIn(BaseModel):
    asset: str
    asset_type: str = "url"
    in_scope: bool = True


@app.post("/projects/{project_id}/scope")
async def add_scope_asset(project_id: str, body: ScopeAssetIn,
                          db: AsyncSession = Depends(get_db)):
    db.add(ScopeAsset(project_id=project_id, asset=body.asset,
                      asset_type=body.asset_type, in_scope=body.in_scope))
    await db.commit()
    return {"project_id": project_id, "asset": body.asset, "in_scope": body.in_scope}


@app.get("/projects/{project_id}/scope")
async def list_scope(project_id: str, db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(ScopeAsset).where(ScopeAsset.project_id == project_id)
    )).scalars().all()
    return [{"asset": a.asset, "type": a.asset_type, "in_scope": a.in_scope} for a in rows]


class AuthorizationIn(BaseModel):
    authorized_by: str
    reference: Optional[str] = None
    rps_limit: Optional[int] = None
    note: Optional[str] = None


@app.post("/projects/{project_id}/authorize")
async def add_authorization(project_id: str, body: AuthorizationIn,
                            db: AsyncSession = Depends(get_db)):
    db.add(Authorization(project_id=project_id, authorized_by=body.authorized_by,
                         reference=body.reference, rps_limit=body.rps_limit, note=body.note))
    await db.commit()
    return {"project_id": project_id, "authorized_by": body.authorized_by,
            "reference": body.reference}


@app.get("/tool-executions")
async def list_tool_executions(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(
        select(ToolExecution).order_by(ToolExecution.id.desc()).limit(100)
    )).scalars().all()
    return [{"tool": t.tool_name, "target": t.target, "status": t.status,
             "duration_ms": t.duration_ms, "findings": t.findings_count,
             "summary": t.summary, "created_at": t.created_at} for t in rows]


@app.post("/orchestrate")
async def orchestrate(target: str, db: AsyncSession = Depends(get_db)):
    """Multi-agent engagement: Recon -> VulnAnalysis -> ChainPlanner -> Bypass -> Report,
    coordinated as distinct agents. Uses stored findings (run scans first for fresh data)."""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")

    from app.services.agents import (ReconAgent, VulnAnalysisAgent, ChainPlannerAgent,
                                      BypassAgent, ReportAgent)
    from app.tools.httpx_adapter import HttpxAdapter

    t0 = _time.time()
    results = []

    recon = await asyncio.to_thread(ReconAgent(HttpxAdapter(scope_guard)).run, target)
    results.append(recon)

    findings = (await db.execute(
        select(CandidateFinding).where(CandidateFinding.target.like(f"{target}%"))
    )).scalars().all()
    results.append(VulnAnalysisAgent().run(findings))

    web_input = [{"risk": f.risk.value if f.risk else "Informational",
                  "alert_name": f.alert_name, "param": f.param, "url": f.url}
                 for f in sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.risk, 9))[:25]]
    chain_id = None
    if web_input:
        ca = await asyncio.to_thread(
            ChainPlannerAgent(_get_chain_planner()).run, target, web_input)
        results.append(ca)
        if ca.status == "OK" and ca.data:
            await save_chain_to_db(db, ca.data, target, source="orchestrator")
            chain_id = ca.data.chain_id
    results.append(BypassAgent().run("sqli"))

    chains_n = (await db.execute(
        select(func.count(AttackChain.id)).where(AttackChain.target.like(f"{target}%"))
    )).scalar() or 0
    results.append(ReportAgent().run({"findings": len(findings), "chains": chains_n}))

    db.add(ToolExecution(tool_name="orchestrate", target=target, status="OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=len(findings),
                         summary=f"chain={chain_id}"))
    await db.commit()
    return {
        "target": target,
        "chain_id": chain_id,
        "agents": [{"agent": r.agent, "role": r.role, "status": r.status,
                    "summary": r.summary} for r in results],
    }


# --- Frontend (React + Cytoscape dashboard), served at /ui ---
_FRONTEND_DIR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "frontend")
if _os.path.isdir(_FRONTEND_DIR):
    app.mount("/ui", StaticFiles(directory=_FRONTEND_DIR, html=True), name="ui")
