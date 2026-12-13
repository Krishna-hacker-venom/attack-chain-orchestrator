import asyncio
import sys
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks, Request
from fastapi.responses import PlainTextResponse, JSONResponse
import os as _os
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy import select, func, delete
import uuid

from app.core.config import settings
from app.core.database import engine, get_db
from app.models.finding import Base, Finding, CandidateFinding, FindingStatus, Severity
from app.models.chain import AttackChain, AttackChainStep, ChainStatus, StepStatus
from app.models.artifacts import Evidence, PocScript
from app.models.engagement import Project, ScopeAsset, Authorization, ToolExecution
from app.models.surface import AttackSurface, ValidatedFinding
from app.core.owasp import classify
from app.core.scope_guard import ScopeGuard
from app.core.scope_guard import RateLimiter, ScanWindowGuard, generate_signed_snapshot
from app.models.audit import AuditLog
from app.tools.nmap_adapter import NmapAdapter

from app.services.chain_planner import ChainPlanner
from app.services.chain_persistence import save_chain_to_db
from app.services.finding_correlator import correlate_and_filter
from app.services.finding_match import targets_match
from app.services.zap_adapter import ZapAdapter



@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    # Idempotent enum top-up for pre-existing databases: create_all never ALTERs an
    # existing type, so a DB created before CRITICAL was added would reject it. PG
    # stores the enum *name* as the label (INFO/LOW/MEDIUM/HIGH/CRITICAL). Runs
    # outside a transaction (AUTOCOMMIT, required for ADD VALUE); harmless on a fresh
    # DB (value already present) and on any non-PostgreSQL backend.
    try:
        async with engine.connect() as conn:
            conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.exec_driver_sql(
                "ALTER TYPE severity ADD VALUE IF NOT EXISTS 'CRITICAL'")
    except Exception as _e:  # pragma: no cover - best-effort migration
        import sys
        print(f"[lifespan] severity enum top-up skipped: {_e}", file=sys.stderr)
    yield
    await engine.dispose()


app = FastAPI(title="Attack Chain Orchestrator", lifespan=lifespan)


# --- Safety middleware: optional API-token auth + SAFE_MODE active-scan gate ---
# Active/intrusive endpoints that are blocked while SAFE_MODE is on. Passive recon
# (whatweb/httpx/subfinder/wafw00f-detect/testssl), the asset map, chain planning,
# reporting, RAG and project mgmt stay available.
_ACTIVE_EXACT = {
    "/scan/zap/full", "/scan/nuclei", "/scan/nikto", "/scan/sqlmap",
    "/scan/xsstrike", "/scan/dalfox", "/scan/masscan", "/scan/katana",
    "/scan/metasploit/check", "/exploit/metasploit", "/exploit/auto",
    "/authz/idor-test", "/firewall/test-boundary", "/firewall/adaptive-boundary",
    "/firewall/rate-limit-test", "/firewall/parser-differential",
    "/firewall/gotestwaf", "/firewall/effectiveness",
}
# Endpoints that can FIRE a weaponized exploit (vs. only verify). These additionally
# require scan_mode="exploit" (not just "active") AND settings.msf_auto_exploit; in
# "active" mode they run but stay check-only. The gate below allows them under active;
# the arming decision (whether a payload actually launches) is made per-request.
_EXPLOIT_FIRE_PATHS = {"/exploit/metasploit", "/exploit/auto"}
# The WAF-testing endpoints — the only active ones allowed in "waf" mode.
_WAF_TEST_PATHS = {"/firewall/test-boundary", "/firewall/adaptive-boundary",
                   "/firewall/rate-limit-test", "/firewall/parser-differential",
                   "/firewall/gotestwaf", "/firewall/effectiveness"}
# Endpoints exempt from API-token auth (health, API docs).
_AUTH_EXEMPT_PREFIXES = ("/docs", "/redoc", "/openapi.json", "/health", "/favicon")


def _scan_mode() -> str:
    m = (settings.scan_mode or "").strip().lower()
    if m in ("safe", "waf", "active", "exploit"):
        return m
    return "safe" if settings.safe_mode else "active"


def _exploit_armed() -> bool:
    """True only when weaponized Metasploit exploitation is double-armed: scan_mode
    'exploit' AND MSF_AUTO_EXPLOIT=true. Anything less => Metasploit stays check-only."""
    return _scan_mode() == "exploit" and bool(getattr(settings, "msf_auto_exploit", False))


def _is_active_path(path: str, method: str) -> bool:
    if method != "POST":
        return False
    if path in _ACTIVE_EXACT:
        return True
    if path.startswith("/scan/nmap"):        # /scan/nmap, /scan/nmap/nse, /scan/nmap/chain
        return True
    if path.startswith("/scan/metasploit") or path.startswith("/exploit/"):
        return True
    if path.startswith("/chains/") and path.endswith("/execute"):
        return True
    return False


@app.middleware("http")
async def safety_gate(request: Request, call_next):
    path, method = request.url.path, request.method
    # 1) Optional API-token auth (when API_TOKEN is set).
    if settings.api_token and not path.startswith(_AUTH_EXEMPT_PREFIXES):
        if request.headers.get("x-api-token") != settings.api_token:
            return JSONResponse(status_code=401,
                                content={"detail": "Missing or invalid X-API-Token header"})
    # 2) Scan-mode gate. "active" and "exploit" both allow the active endpoints; the
    # exploit-FIRING decision (whether a Metasploit payload actually launches) is a
    # separate per-request arming check (_exploit_armed), so exploit endpoints are
    # reachable in "active" mode but behave check-only there.
    mode = _scan_mode()
    if mode not in ("active", "exploit") and _is_active_path(path, method):
        # In "waf" mode the WAF-testing endpoints are allowed; everything else active is not.
        if mode == "waf" and path in _WAF_TEST_PATHS:
            pass
        elif mode == "waf":
            return JSONResponse(status_code=403, content={
                "detail": "SCAN_MODE=waf (WAF-testing only): this endpoint is blocked because "
                          "it goes beyond WAF testing. Allowed: /firewall/detect, "
                          "/firewall/test-boundary, /firewall/adaptive-boundary, "
                          "/firewall/rate-limit-test, /firewall/parser-differential, "
                          "/firewall/gotestwaf, /firewall/effectiveness. To run "
                          "other active scans set SCAN_MODE=active — only if your authorization covers it.",
                "scan_mode": "waf", "blocked_path": path})
        else:  # safe
            return JSONResponse(status_code=403, content={
                "detail": "SCAN_MODE=safe: active/intrusive scanning is disabled. Passive recon, "
                          "detection, planning and reporting still work. Set SCAN_MODE=waf for "
                          "WAF-testing, or SCAN_MODE=active for a full engagement — only within "
                          "your authorized scope.",
                "scan_mode": "safe", "blocked_path": path})
    return await call_next(request)

# Engagement scope comes from config (ENGAGEMENT_SCOPE), defaulting to the local lab.
TEST_SCOPE = [s.strip() for s in settings.engagement_scope.split(",") if s.strip()]
# Empty ENGAGEMENT_SCOPE -> ScopeGuard runs UNRESTRICTED (every target allowed). This
# is deliberate: for programs where nothing is out of scope, you need not configure a
# scope at all. Set ENGAGEMENT_SCOPE to confine scanning. SAFE_MODE / rate-cap /
# detection-only contract still apply independently.
scope_guard = ScopeGuard(TEST_SCOPE)
if scope_guard.unrestricted:
    print("[scope] ENGAGEMENT_SCOPE is empty -> UNRESTRICTED mode: all targets allowed. "
          "Set ENGAGEMENT_SCOPE to confine scanning.", file=sys.stderr)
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


async def _guard(db: "AsyncSession", tool: str, target: str) -> None:
    """Shared scope + rate-limit + audit gate for tool routes. Raises HTTPException
    (403/429) and writes an AuditLog row on rejection; logs ALLOWED on success.
    Mirrors the inline pattern used by the older scan routes, in one place."""
    try:
        scope_guard.validate_or_raise(target)
    except Exception as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name=tool,
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
    if not rate_limiter.allow(tool, target):
        db.add(AuditLog(event_type="RATE_LIMIT", target=target, tool_name=tool,
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name=tool, result="ALLOWED"))
    await db.commit()


@app.get("/health")
async def health():
    from app.core.engagement import describe
    return {"status": "ok", "engagement": describe(),
            "scope": TEST_SCOPE or "*",
            "scope_unrestricted": scope_guard.unrestricted,
            "scan_mode": _scan_mode(),
            "safe_mode": settings.safe_mode,
            "exploit_armed": _exploit_armed(),
            "api_token_required": bool(settings.api_token)}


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
async def trigger_zap_scan(target: str, background_tasks: BackgroundTasks,
                           active: bool = True, db: AsyncSession = Depends(get_db)):
    """Start a ZAP scan. active=True (default) = spider + active scan (active/full scan
    types); active=False = spider + ZAP passive scan only (the 'passive' scan type)."""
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
    scan_status_store[scan_id] = {"status": "running", "target": target,
                                  "phase": "starting", "percent": 0,
                                  "active": bool(active)}

    background_tasks.add_task(run_zap_scan_pipeline, scan_id, target, bool(active))
    return {"scan_id": scan_id, "status": "started", "target": target,
            "active": bool(active)}


@app.get("/scan/zap/{scan_id}")
async def get_zap_scan_status(scan_id: str):
    result = scan_status_store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="scan_id not found")
    return result


async def run_zap_scan_pipeline(scan_id: str, target: str, active: bool = True):
    try:
        # Live progress: the worker thread calls on_progress as the spider/active scan
        # advance; we mirror it into scan_status_store so GET /scan/zap/{id} (and the
        # dashboard / full_run.sh) can show a real completion status instead of a binary
        # running/completed. (dict assignment is atomic under the GIL.)
        def on_progress(phase, percent, extra):
            cur = scan_status_store.get(scan_id, {})
            cur.update({"status": "running", "phase": phase, "percent": percent,
                        "target": target, "active": active})
            if extra.get("urls") is not None:
                cur["urls_found"] = extra["urls"]
            scan_status_store[scan_id] = cur

        # ZapAdapter sync hai, FastAPI BackgroundTasks ise threadpool mein chalata hai
        raw = await asyncio.to_thread(zap_adapter.run_scan, target, on_progress, active)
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
async def list_candidate_findings(target: str | None = None,
                                  db: AsyncSession = Depends(get_db)):
    """List candidate findings. `target` (optional) filters to one engagement target,
    matched on normalized host so the same target matches however it is written
    (scheme, trailing slash, path, default vs explicit port) — same rule as the table."""
    result = await db.execute(select(CandidateFinding))
    rows = result.scalars().all()
    if target:
        rows = [r for r in rows if targets_match(target, r.target)]
    return rows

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

    # Promote a confirmed finding into the first-class validated_findings table
    # (spec Section 6). Idempotent: don't duplicate on repeated VALIDATED PATCHes.
    if finding.status == FindingStatus.VALIDATED:
        exists = (await db.execute(
            select(ValidatedFinding.id).where(
                ValidatedFinding.candidate_finding_id == finding.id)
        )).scalars().first()
        if not exists:
            db.add(ValidatedFinding(
                candidate_finding_id=finding.id, target=finding.target,
                source_tool=finding.source_tool, alert_name=finding.alert_name,
                url=finding.url, param=finding.param, risk=finding.risk,
                owasp_category=finding.owasp_category, note=update.note))
    elif finding.status == FindingStatus.REJECTED:
        # If it was previously promoted then rejected, retract it.
        stale = (await db.execute(
            select(ValidatedFinding).where(
                ValidatedFinding.candidate_finding_id == finding.id)
        )).scalars().first()
        if stale:
            await db.delete(stale)

    await db.commit()
    await db.refresh(finding)
    return finding


@app.post("/findings/validate")
async def validate_target_findings(target: str, limit: int = 100,
                                   db: AsyncSession = Depends(get_db)):
    """Non-destructively RE-CHECK the HYPOTHESIS findings for `target` and mark each
    VALIDATED / REJECTED (false positive) / left HYPOTHESIS (unverified), attaching the
    captured request/response as Evidence. The false-positive killer (gap #1): it only
    REJECTS what it can disprove and only VALIDATES what it can re-observe — grounded
    (#5) and reproducible (#4). Rate-capped + scope-guarded like every other tool."""
    await _guard(db, "validator", target)
    from app.services.validator import validate_finding as run_validation
    from app.services.evidence import to_evidence_kwargs
    from app.core.engagement import request_headers, Pacer

    rows = (await db.execute(
        select(CandidateFinding)
        .where(CandidateFinding.target.like(f"{target}%"))
        .where(CandidateFinding.status == FindingStatus.HYPOTHESIS)
        # Correlation hypotheses are derived from other findings, not directly
        # re-fetchable — don't HTTP re-check them (their grounding is their sources).
        .where(CandidateFinding.source_tool != "correlation")
        .order_by(CandidateFinding.id)
        .limit(max(1, min(int(limit or 100), 500)))
    )).scalars().all()

    from urllib.parse import urljoin

    headers = request_headers() or None
    pacer = Pacer()
    summary = {"VALIDATED": 0, "REJECTED": 0, "UNVERIFIED": 0}
    results = []
    for f in rows:
        # Some tools (e.g. nikto) store a path-only URL; re-checking needs an absolute
        # URL, so resolve it against the target host.
        url = f.url if (f.url or "").startswith("http") else urljoin(target, f.url or "")
        verdict = await asyncio.to_thread(
            run_validation, alert_name=f.alert_name, url=url, param=f.param,
            owasp=f.owasp_category, headers=headers, pacer=pacer)
        v = verdict["verdict"]
        summary[v] = summary.get(v, 0) + 1
        ev = verdict.get("evidence")
        if ev:
            db.add(Evidence(**to_evidence_kwargs(
                ev, target=f.target, finding_id=f.id, source_tool="validator")))
        f.confidence = (verdict.get("confidence") or "")[:20] or None
        if v == "VALIDATED":
            f.status = FindingStatus.VALIDATED
            exists = (await db.execute(select(ValidatedFinding.id).where(
                ValidatedFinding.candidate_finding_id == f.id))).scalars().first()
            if not exists:
                db.add(ValidatedFinding(
                    candidate_finding_id=f.id, target=f.target, source_tool=f.source_tool,
                    alert_name=f.alert_name, url=f.url, param=f.param, risk=f.risk,
                    owasp_category=f.owasp_category, validated_by="auto-validator",
                    note=(verdict.get("reason") or "")[:500] or None))
        elif v == "REJECTED":
            f.status = FindingStatus.REJECTED
            stale = (await db.execute(select(ValidatedFinding).where(
                ValidatedFinding.candidate_finding_id == f.id))).scalars().first()
            if stale:
                await db.delete(stale)
        # UNVERIFIED -> status stays HYPOTHESIS (we never reject what we can't disprove)
        results.append({"id": f.id, "alert_name": f.alert_name, "verdict": v,
                        "check": verdict.get("check"), "confidence": verdict.get("confidence"),
                        "reason": verdict.get("reason")})
    await db.commit()
    return {"target": target, "checked": len(rows), **summary, "results": results}


async def _run_correlation(db: AsyncSession, target: str, limit: int = 150) -> dict:
    """Core correlation engine, shared by POST /correlate and POST /orchestrate.
    Fingerprints tech -> looks up REAL CVEs per component (generic token only; the
    target is NEVER sent to the CVE source) -> relates the target's real findings ->
    grounded HYPOTHESES, persisted idempotently as source_tool='correlation' so they
    flow into validate -> report. Returns the result dict. Does NOT scope/rate gate —
    each caller gates before invoking it."""
    from app.services.fingerprint import fingerprint_tech
    from app.services import cve_lookup
    from app.services.correlation import correlate as run_correlate
    from app.core.engagement import request_headers, Pacer

    headers = request_headers() or None
    pacer = Pacer()
    # 1) recon: non-destructive tech fingerprint
    components = await asyncio.to_thread(fingerprint_tech, target, headers=headers, pacer=pacer)
    # 2) real CVEs per detected component (generic token only — target NEVER sent)
    cve_map = {}
    for c in components:
        recs = await asyncio.to_thread(cve_lookup.lookup, c["name"], c.get("version"),
                                       c.get("ecosystem"))
        if recs:
            cve_map[(c["name"], c.get("version") or "")] = recs
    # 3) the target's real findings (never plan off a rejected one)
    rows = (await db.execute(
        select(CandidateFinding)
        .where(CandidateFinding.target.like(f"{target}%"))
        .where(CandidateFinding.status != FindingStatus.REJECTED)
        .where(CandidateFinding.source_tool != "correlation")
        .order_by(CandidateFinding.id).limit(max(1, min(int(limit or 150), 500)))
    )).scalars().all()
    findings = [{"id": f.id, "alert_name": f.alert_name,
                 "status": f.status.value if f.status else None,
                 "owasp": f.owasp_category, "evidence": f.raw_evidence} for f in rows]

    # 4) optional LLM narration (grounded; CVE ids filtered inside run_correlate)
    narrate = None
    if settings.allow_external_llm:
        def narrate(facts):
            planner = _get_chain_planner()
            prompt = ("You are a senior pentester. From these GROUNDED facts about one "
                      "target, write one short paragraph on the most likely attack path. "
                      "Do NOT invent CVE identifiers; use only what is given.\n\n" + facts)
            resp = planner.client.chat.completions.create(
                model=planner.model_name,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2, max_tokens=320, **planner._provider_extra_kwargs())
            return resp.choices[0].message.content

    result = await asyncio.to_thread(run_correlate, target, cve_map=cve_map,
                                     findings=findings, narrate=narrate)

    # 5) persist hypotheses (idempotent: replace prior correlation rows for this target)
    await db.execute(delete(CandidateFinding).where(
        CandidateFinding.target.like(f"{target}%"),
        CandidateFinding.source_tool == "correlation"))
    sev_map = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
               "Medium": Severity.MEDIUM, "Low": Severity.LOW, "Informational": Severity.INFO}
    for h in result["hypotheses"]:
        ev = h["rationale"]
        if h.get("cves"):
            ev += " | real CVEs: " + "; ".join(f"{c['id']} {c.get('url', '')}" for c in h["cves"][:5])
        if h.get("related_finding_ids"):
            ev += " | related findings: " + ",".join(str(i) for i in h["related_finding_ids"])
        db.add(CandidateFinding(
            scan_id="correlation", target=target, source_tool="correlation",
            alert_name=h["title"][:255], url=target, param=None,
            risk=sev_map.get(h["severity"], Severity.MEDIUM), confidence="hypothesis",
            owasp_category=h["owasp"], affected_urls_count=1,
            raw_evidence=ev[:4000], status=FindingStatus.HYPOTHESIS))
    db.add(AuditLog(event_type="CORRELATE", target=target, tool_name="correlate",
                    result="ALLOWED", reason=f"{len(result['hypotheses'])} hypotheses"))
    await db.commit()
    return {"target": target, "components": components, "cve_components": len(cve_map),
            "hypotheses": result["hypotheses"], "narrative": result["narrative"]}


@app.post("/correlate")
async def correlate_target(target: str, limit: int = 150,
                           db: AsyncSession = Depends(get_db)):
    """Correlation engine: relate what recon observed into grounded vuln hypotheses.
    Each is tied to a REAL example — the actual CVEs for a detected outdated component
    (live NVD/OSV, generic token only, target never sent), or the real findings that
    imply an attack. The LLM only narrates; invented CVE ids are stripped. Every
    hypothesis is stored as a HYPOTHESIS so it flows into validate -> report."""
    await _guard(db, "correlate", target)
    return await _run_correlation(db, target, limit=limit)


@app.get("/validated-findings")
async def list_validated_findings(target: Optional[str] = None,
                                  db: AsyncSession = Depends(get_db)):
    """The analyst-confirmed subset of findings (spec Section 6: validated_findings)."""
    q = select(ValidatedFinding)
    if target:
        q = q.where(ValidatedFinding.target.like(f"{target}%"))
    rows = (await db.execute(q.order_by(ValidatedFinding.id.desc()))).scalars().all()
    return [{
        "id": v.id, "candidate_finding_id": v.candidate_finding_id, "target": v.target,
        "source_tool": v.source_tool, "alert_name": v.alert_name, "url": v.url,
        "param": v.param, "risk": v.risk.value if v.risk else None,
        "owasp_category": v.owasp_category, "validated_by": v.validated_by,
        "note": v.note, "validated_at": v.validated_at,
    } for v in rows]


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


# --- Attack surface map: build + persist (spec Section 6: attack_surfaces) ---
import json as _json


@app.post("/attack-surfaces")
async def build_attack_surface(target: str, ports: str = "22,80,443,3000,8080",
                               db: AsyncSession = Depends(get_db)):
    """Build the target's asset/surface map and persist a snapshot to
    attack_surfaces (previously in-memory only)."""
    await _guard(db, "attack-surface", target)
    surface = await _build_asset_map_via_http(target, ports, db)
    hosts = surface.get("hosts", {}) if isinstance(surface, dict) else {}
    endpoint_count = 0
    for h in hosts.values():
        if isinstance(h, dict):
            web = h.get("web") or {}
            endpoint_count += len(web.get("endpoints", []) if isinstance(web, dict) else [])
            endpoint_count += len(h.get("findings", []) or [])
    row = AttackSurface(target=target, host_count=len(hosts),
                        endpoint_count=endpoint_count,
                        surface=_json.dumps(surface)[:1_000_000], source="asset_map")
    db.add(row)
    await db.commit()
    await db.refresh(row)
    return {"id": row.id, "target": target, "host_count": row.host_count,
            "endpoint_count": row.endpoint_count, "surface": surface}


@app.get("/attack-surfaces")
async def list_attack_surfaces(target: Optional[str] = None,
                               db: AsyncSession = Depends(get_db)):
    """List persisted attack-surface snapshots (newest first)."""
    q = select(AttackSurface)
    if target:
        q = q.where(AttackSurface.target.like(f"{target}%"))
    rows = (await db.execute(q.order_by(AttackSurface.id.desc()).limit(50))).scalars().all()
    return [{"id": s.id, "target": s.target, "host_count": s.host_count,
             "endpoint_count": s.endpoint_count, "source": s.source,
             "created_at": s.created_at,
             "surface": _json.loads(s.surface) if s.surface else None} for s in rows]


# --- Module 3: Nuclei (sandboxed) ---
from app.tools.nuclei_adapter import NucleiAdapter
from app.tools.nikto_adapter import NiktoAdapter
from app.tools.sqlmap_adapter import SqlmapAdapter
from app.tools.testssl_adapter import TestsslAdapter
from app.tools.katana_adapter import KatanaAdapter
from app.tools.whatweb_adapter import WhatWebAdapter
from app.tools.masscan_adapter import MasscanAdapter
from app.tools.schemathesis_adapter import SchemathesisAdapter
from app.tools.semgrep_adapter import SemgrepAdapter
from app.tools.codeql_adapter import CodeqlAdapter
from app.tools.dalfox_adapter import DalfoxAdapter
from app.tools.metasploit_adapter import MetasploitAdapter
nuclei = NucleiAdapter(scope_guard)
sqlmap = SqlmapAdapter(scope_guard)
dalfox = DalfoxAdapter(scope_guard)
metasploit = MetasploitAdapter(scope_guard)
testssl = TestsslAdapter(scope_guard)
katana = KatanaAdapter(scope_guard)
whatweb = WhatWebAdapter(scope_guard)
masscan = MasscanAdapter(scope_guard)
schemathesis = SchemathesisAdapter(scope_guard)
# SAST (static source-code analysis) — read LOCAL code, never a remote target, so
# no network ScopeGuard; path is confined by resolve_local_path_in_scope() instead.
semgrep_sast = SemgrepAdapter()
codeql_sast = CodeqlAdapter()
_SAST_SEV = {"Critical": Severity.CRITICAL, "High": Severity.HIGH,
             "Medium": Severity.MEDIUM, "Low": Severity.LOW,
             "Informational": Severity.INFO}


@app.post("/scan/sast")
async def scan_sast(path: str = ".", engine: str = "semgrep",
                    config: str = "auto", language: "str | None" = None,
                    db: AsyncSession = Depends(get_db)):
    """SAST — static source-code analysis over a LOCAL path (semgrep and/or codeql).

    This reads source code; it never sends a request to a remote target, so it is
    detection-only and runs in any scan-mode. `engine`: semgrep | codeql | both.
    The path is confined to the allowed SAST roots (SAST_ALLOWED_ROOTS, default this
    project's root) — the filesystem analog of ScopeGuard — so it cannot be aimed at
    arbitrary files or escape via `..`/symlinks. Findings land in the same
    CandidateFinding store (OWASP-classified) as the black-box scanners, so /report,
    /candidate-findings and the dashboard pick them up.
    """
    from app.core.scope_guard import resolve_local_path_in_scope, ScopePathError
    try:
        real = resolve_local_path_in_scope(path)
    except ScopePathError as e:
        db.add(AuditLog(event_type="SCOPE_CHECK", target=str(path)[:255], tool_name="sast",
                        result="REJECTED", reason=str(e)[:500]))
        await db.commit()
        raise HTTPException(status_code=403, detail=f"Path out of SAST scope: {e}")
    if not rate_limiter.allow("sast", real):
        db.add(AuditLog(event_type="RATE_LIMIT", target=real[:255], tool_name="sast",
                        result="REJECTED", reason="rate limit exceeded"))
        await db.commit()
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    db.add(AuditLog(event_type="SCOPE_CHECK", target=real[:255], tool_name="sast", result="ALLOWED"))
    await db.commit()

    engine = (engine or "semgrep").lower()
    engines = ["semgrep", "codeql"] if engine == "both" else [engine]
    scan_id = str(uuid.uuid4())
    all_findings: list = []
    errors: list = []
    for eng in engines:
        if eng == "semgrep":
            results = await asyncio.to_thread(semgrep_sast.execute, real, config)
        elif eng == "codeql":
            results = await asyncio.to_thread(codeql_sast.execute, real, language)
        else:
            errors.append(f"unknown engine: {eng}")
            continue
        for f in results:
            if "error" in f:
                errors.append(f"{eng}: {f['error']}")
                continue
            db.add(CandidateFinding(
                scan_id=scan_id,
                target=real[:255],
                source_tool=eng,
                alert_name=str(f.get("name") or "sast-finding")[:255],
                url=str(f.get("url") or f.get("file") or real),
                param=None,
                risk=_SAST_SEV.get(f.get("severity", "Informational"), Severity.INFO),
                confidence=str(f.get("confidence"))[:20] if f.get("confidence") else None,
                owasp_category=classify(f),
                affected_urls_count=1,
                raw_evidence=(f.get("message") or f.get("evidence") or "") or None,
                status=FindingStatus.HYPOTHESIS,
            ))
            all_findings.append(f)
    await db.commit()
    return {"path": real, "engine": engine, "scan_id": scan_id,
            "count": len(all_findings), "errors": errors, "findings": all_findings}


@app.post("/scan/nuclei")
async def run_nuclei(target: str, severity: str = "low,medium,high,critical",
                     tags: str = "", exclude_tags: str = "", timeout: int = 0,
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

    findings = await asyncio.to_thread(nuclei.execute, target, severity, tags, exclude_tags, timeout)

    _NUCLEI_SEVERITY_MAP = {
        "info": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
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
            # Use the human-readable message as the name (nikto's numeric id alone is
            # meaningless in a report); keep the id in the evidence for traceability.
            alert_name=(finding.get("message") or finding.get("id") or "nikto finding")[:255],
            url=finding["url"],
            param=None,
            risk=Severity.INFO,
            confidence=None,
            owasp_category=classify({
                "tags": finding["tags"],
                "name": finding["message"],
            }),
            affected_urls_count=1,
            raw_evidence=f"[nikto id {finding.get('id')}] {finding.get('message', '')}",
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
async def scan_sqlmap(target: str, tamper: Optional[str] = None,
                      db: AsyncSession = Depends(get_db)):
    """SQLMap DETECTION-only scan (--level=1 --risk=1, no dump/shell).
    target: full URL with a query parameter, e.g. http://host/rest/products/search?q=test
    tamper: optional CSV of whitelisted WAF-bypass tamper scripts
    (e.g. `space2comment,randomcase,charencode`). Evasion only — still detection-only."""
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
    from app.tools.sqlmap_adapter import sanitize_tampers
    tampers = sanitize_tampers(tamper)
    db.add(AuditLog(event_type="SCOPE_CHECK", target=target, tool_name="sqlmap",
                    result="ALLOWED",
                    reason=(f"tamper={','.join(tampers)}" if tampers else None)))
    await db.commit()

    findings = await asyncio.to_thread(sqlmap.execute, target, tamper)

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
        "waf_bypass_tampers": tampers,
        "findings_saved": len(saved),
        "findings": findings,
    }


@app.post("/scan/xsstrike")
async def scan_xsstrike(target: str, post_data: Optional[str] = None,
                        db: AsyncSession = Depends(get_db)):
    """XSStrike XSS detection with WAF-evading payload generation (detection use).
    target: parameterized URL, e.g. http://host/page?q=test. Reports the evading
    vectors it found to reflect/fire; confirmed hits persist as A03 findings."""
    await _guard(db, "xsstrike", target)
    t0 = _time.time()
    from app.tools.xsstrike_adapter import XsstrikeAdapter
    result = await asyncio.to_thread(XsstrikeAdapter(scope_guard).execute, target, post_data)
    err = not result.get("ok")
    scan_id = str(uuid.uuid4())
    saved = 0
    if not err and result.get("vulnerable"):
        for vec in (result.get("vectors") or ["(reflected XSS confirmed)"]):
            db.add(CandidateFinding(
                scan_id=scan_id, target=target, source_tool="xsstrike",
                alert_name="Cross-Site Scripting (XSS)", url=target, param=None,
                risk=Severity.HIGH, confidence=str(result.get("confidence") or ""),
                owasp_category=classify({"name": "cross-site scripting", "tags": ["xss"]}),
                affected_urls_count=1, raw_evidence=f"vector: {vec}"[:2000],
                status=FindingStatus.HYPOTHESIS))
            saved += 1
    db.add(ToolExecution(tool_name="xsstrike", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=(result.get("error") if err
                                  else f"vulnerable={result.get('vulnerable')} "
                                       f"vectors={len(result.get('vectors', []))} "
                                       f"waf={result.get('waf', {}).get('status')}")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=result.get("error") or "xsstrike failed")
    return {"target": target, "scan_id": scan_id, "findings_saved": saved, **result}


@app.post("/scan/dalfox")
async def scan_dalfox(target: str, method: str = "GET",
                      data: Optional[str] = None, cookies: Optional[str] = None,
                      blind_url: Optional[str] = None, params: Optional[str] = None,
                      waf_evasion: bool = False, follow_redirects: bool = False,
                      min_confidence: str = "low", timeout: int = 0,
                      db: AsyncSession = Depends(get_db)):
    """Dalfox XSS detection (sandboxed). `target`: a parameterised URL, e.g.
    http://host/page?q=test. Mines params, classifies reflection context, fires a tuned
    XSS matrix and (for DOM) verifies execution. Confirmed/reflected vectors persist as
    A03 HYPOTHESIS findings for a human to validate. `params`: CSV of parameter names to
    restrict to. `blind_url`: operator-provided OOB callback for blind XSS."""
    await _guard(db, "dalfox", target)
    t0 = _time.time()
    param_list = [p.strip() for p in params.split(",")] if params else None
    result = await asyncio.to_thread(
        dalfox.execute, target, method, data, cookies, blind_url, None, param_list,
        waf_evasion, follow_redirects, False, min_confidence, timeout)
    err = not result.get("ok")
    scan_id = str(uuid.uuid4())
    saved = 0
    _SEV = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW,
            "info": Severity.INFO}
    if not err:
        for f in result.get("findings", []):
            if f.get("type") not in ("V", "R", "A"):   # skip grep/informational noise
                continue
            db.add(CandidateFinding(
                scan_id=scan_id, target=target, source_tool="dalfox",
                alert_name="Cross-Site Scripting (XSS)", url=f.get("url") or target,
                param=f.get("param"), risk=_SEV.get(f.get("severity"), Severity.MEDIUM),
                confidence=str(f.get("confidence") or ""),
                owasp_category=classify({"name": "cross-site scripting", "tags": ["xss"]}),
                affected_urls_count=1,
                raw_evidence=f"[{f.get('kind')}] {f.get('inject_type') or ''} "
                             f"{f.get('payload') or ''} | {f.get('evidence') or ''}"[:2000],
                status=FindingStatus.HYPOTHESIS))
            saved += 1
    db.add(ToolExecution(tool_name="dalfox", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=(result.get("error") if err
                                  else f"findings={len(result.get('findings', []))} "
                                       f"verified={result.get('verified_count', 0)}")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=result.get("error") or "dalfox failed")
    return {"target": target, "scan_id": scan_id, "findings_saved": saved, **result}


class MsfCheckInput(BaseModel):
    module: str
    rhost: str
    rport: Optional[int] = None
    options: dict = {}


class MsfExploitInput(BaseModel):
    module: str
    rhost: str
    rport: Optional[int] = None
    options: dict = {}
    payload: Optional[str] = None
    lhost: Optional[str] = None
    lport: Optional[int] = None
    cmd: Optional[str] = None


class AutoExploitInput(BaseModel):
    target: Optional[str] = None            # host to pull discovered services from (nmap)
    services: list[dict] = []               # explicit [{host, port, service}] (overrides target)
    lhost: Optional[str] = None
    lport: Optional[int] = None
    timeout: int = 0


async def _persist_msf_result(db, target, results, armed):
    """Persist Metasploit per-module verdicts: a VULNERABLE check or an opened session
    becomes a CandidateFinding; an opened session is evidence-backed so it is VALIDATED,
    a check is a HYPOTHESIS. Returns the number of findings saved."""
    from app.tools.metasploit_adapter import VULNERABLE, SESSION_OPENED
    saved = 0
    for r in results:
        v = r.get("verdict")
        if v not in (VULNERABLE, SESSION_OPENED):
            continue
        is_session = v == SESSION_OPENED
        db.add(CandidateFinding(
            scan_id=str(uuid.uuid4()), target=target, source_tool="metasploit",
            alert_name=f"{'Exploited' if is_session else 'Exploitable'}: {r.get('module')}",
            url=f"{r.get('rhost')}:{r.get('rport') or ''}".rstrip(":"),
            param=None,
            risk=Severity.CRITICAL if is_session else Severity.HIGH,
            confidence="confirmed" if is_session else "check",
            owasp_category=classify({"name": r.get("module") or "",
                                     "tags": ["rce", "exploit", "vulnerable-component"]}),
            affected_urls_count=1,
            raw_evidence=f"[{v}] {r.get('detail') or ''}"[:2000],
            status=FindingStatus.VALIDATED if is_session else FindingStatus.HYPOTHESIS))
        saved += 1
    return saved


@app.post("/scan/metasploit/check")
async def metasploit_check(body: MsfCheckInput, db: AsyncSession = Depends(get_db)):
    """Verify ONE Metasploit module against a host via its `check` method — no payload is
    ever fired. Reports whether the target is (appears) vulnerable, as a HYPOTHESIS. This
    is the detection-grade use of Metasploit and is allowed in SCAN_MODE=active."""
    await _guard(db, "metasploit", body.rhost)
    t0 = _time.time()
    out = await asyncio.to_thread(metasploit.check, body.module, body.rhost,
                                  body.rport, body.options)
    if not out.get("ok"):
        db.add(ToolExecution(tool_name="metasploit", target=body.rhost, status="ERROR",
                             duration_ms=int((_time.time() - t0) * 1000), findings_count=0,
                             summary=(out.get("error") or "check failed")[:500]))
        await db.commit()
        raise HTTPException(status_code=502, detail=out.get("error") or "metasploit check failed")
    saved = await _persist_msf_result(db, body.rhost, out["results"], armed=False)
    db.add(ToolExecution(tool_name="metasploit", target=body.rhost, status="OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=f"check {body.module} -> "
                                 f"{out['results'][0]['verdict'] if out['results'] else '?'}"[:500]))
    await db.commit()
    return {"target": body.rhost, "mode": "check", "findings_saved": saved, **out}


@app.post("/exploit/metasploit")
async def metasploit_exploit(body: MsfExploitInput, db: AsyncSession = Depends(get_db)):
    """Run ONE Metasploit exploit module. DOUBLE-ARMED: it only FIRES a payload when
    scan_mode=="exploit" AND MSF_AUTO_EXPLOIT=true. Otherwise it safely downgrades to a
    `check` and tells you how to arm. AutoCheck stays on even when armed, so Metasploit
    refuses to fire at a target its own check reports Safe."""
    await _guard(db, "metasploit", body.rhost)
    armed = _exploit_armed()
    t0 = _time.time()
    if armed:
        out = await asyncio.to_thread(
            metasploit.exploit, body.module, body.rhost, body.rport, body.options,
            body.payload, body.lhost, body.lport, body.cmd)
    else:
        out = await asyncio.to_thread(metasploit.check, body.module, body.rhost,
                                      body.rport, body.options)
    if not out.get("ok"):
        raise HTTPException(status_code=502, detail=out.get("error") or "metasploit failed")
    saved = await _persist_msf_result(db, body.rhost, out["results"], armed=armed)
    db.add(ToolExecution(tool_name="metasploit", target=body.rhost,
                         status="OK", duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=saved,
                         summary=f"{'exploit' if armed else 'check(not armed)'} {body.module}"[:500]))
    await db.commit()
    resp = {"target": body.rhost, "armed": armed,
            "mode": "exploit" if armed else "check", "findings_saved": saved, **out}
    if not armed:
        resp["note"] = ("Exploit NOT fired — ran check only. To weaponize, set "
                        "SCAN_MODE=exploit AND MSF_AUTO_EXPLOIT=true (only within authorized "
                        "scope; a fired exploit can crash the target service).")
    return resp


@app.post("/exploit/auto")
async def exploit_auto(body: AutoExploitInput, db: AsyncSession = Depends(get_db)):
    """In-chain auto-exploitation: map discovered services to Metasploit modules and run
    them. Provide `services` explicitly, or a `target` host to pull the latest nmap
    `Finding` rows. DOUBLE-ARMED: exploit modules FIRE only when scan_mode=="exploit" AND
    MSF_AUTO_EXPLOIT=true; otherwise everything runs in verification mode (auxiliary `run`,
    exploit `check`). Every service host is re-scope-checked before any module runs."""
    armed = _exploit_armed()
    services = list(body.services or [])
    if not services and body.target:
        await _guard(db, "exploit_auto", body.target)
        host = body.target
        if "://" in host:
            from urllib.parse import urlparse as _up
            host = _up(host).hostname or host
        host = host.split(":")[0]
        rows = (await db.execute(
            select(Finding).where(Finding.host == host).order_by(Finding.id.desc()).limit(200)
        )).scalars().all()
        services = [{"host": f.host, "port": f.port, "service": f.service} for f in rows]
        if not services:
            raise HTTPException(status_code=404, detail=(
                f"No stored nmap services for host {host!r}. Run POST /scan/nmap?target="
                f"{host} first, or pass an explicit `services` list."))
    if not services:
        raise HTTPException(status_code=400, detail="Provide `services` or a `target` host.")

    # Scope-gate every distinct host up front (defence in depth; the adapter re-checks too).
    for svc in services:
        h = str(svc.get("host") or svc.get("rhost") or "")
        if h:
            scope_guard.validate_or_raise(h)

    t0 = _time.time()
    out = await asyncio.to_thread(metasploit.auto_exploit, services, armed,
                                  body.lhost, body.lport, body.timeout)
    if not out.get("ok"):
        db.add(ToolExecution(tool_name="exploit_auto", target=(body.target or "services"),
                             status="ERROR", duration_ms=int((_time.time() - t0) * 1000),
                             findings_count=0, summary=(out.get("error") or "failed")[:500]))
        await db.commit()
        raise HTTPException(status_code=502, detail=out.get("error") or "auto-exploit failed")
    tgt = body.target or (services[0].get("host") if services else "services")
    saved = await _persist_msf_result(db, tgt, out["results"], armed=armed)
    vuln = sum(1 for r in out["results"] if r["verdict"] in ("VULNERABLE", "SESSION_OPENED"))
    db.add(ToolExecution(tool_name="exploit_auto", target=tgt, status="OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=f"armed={armed} modules={out.get('modules_planned')} "
                                 f"hits={vuln}"[:500]))
    await db.commit()
    resp = {"target": tgt, "armed": armed,
            "mode": "exploit" if armed else "verify", "findings_saved": saved, **out}
    if not armed:
        resp["note"] = ("Verification mode (no payloads fired). To weaponize auto-exploitation, "
                        "set SCAN_MODE=exploit AND MSF_AUTO_EXPLOIT=true — only within authorized "
                        "scope; fired exploits can crash target services.")
    return resp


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
                    "high": Severity.HIGH, "critical": Severity.CRITICAL, "warn": Severity.INFO}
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
_SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
                  Severity.LOW: 3, Severity.INFO: 4}


@app.post("/chains/generate")
async def generate_chain_from_db(target: str, limit: int = 25, grounded: bool = True,
                                 db: AsyncSession = Depends(get_db)):
    """Pull this target's stored candidate_findings and plan an attack chain from
    them (via the Groq planner), persisting it to attack_chains + chain_steps.

    GROUNDED AI (gap #5): by default the planner is fed ONLY findings that the
    non-destructive validator confirmed (status=VALIDATED) — re-observed,
    evidence-backed facts — so the LLM can't build a chain on a hallucinated or
    false-positive finding. REJECTED findings are never used. Pass grounded=false to
    plan from raw hypotheses (less reliable; clearly flagged in the response)."""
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
    # Never plan from a proven false positive.
    q = (select(CandidateFinding)
         .where(CandidateFinding.target.like(f"{target}%"))
         .where(CandidateFinding.status != FindingStatus.REJECTED))
    if grounded:
        q = q.where(CandidateFinding.status == FindingStatus.VALIDATED)
    findings = (await db.execute(q)).scalars().all()
    if not findings:
        if grounded:
            raise HTTPException(
                status_code=409,
                detail=f"No VALIDATED findings for {target!r}. Run POST "
                       f"/findings/validate?target={target} first so the plan is grounded "
                       f"in re-observed, evidence-backed findings — or pass grounded=false "
                       f"to plan from raw hypotheses (less reliable).",
            )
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
            "status": f.status.value if f.status else None,
            "confidence": f.confidence,
        }
        for f in findings[:limit]
    ]

    planner = _get_chain_planner()
    chain = await asyncio.to_thread(
        planner.generate_chain_from_web_findings, target, web_input
    )
    await save_chain_to_db(db, chain, target,
                           source="validated_findings" if grounded else "db_findings")
    await db.commit()

    return {
        "target": target,
        "grounded": grounded,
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

    # exploit_armed mirrors the API double-arming: metasploit steps fire a payload only
    # when scan_mode=="exploit" AND MSF_AUTO_EXPLOIT=true; otherwise they verify (check).
    executor = ChainExecutor(scope_guard, exploit_armed=_exploit_armed())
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
                          waf_check: bool = True,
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

    # Reproducible proof (gap #4): attach each finding's latest captured evidence
    # (curl repro + response snippet + integrity hash) from the shared evidence table.
    from app.services.evidence import summarize_evidence
    ev_rows = (await db.execute(
        select(Evidence).where(Evidence.target.like(like)).order_by(Evidence.id)
    )).scalars().all()
    evidence_by_finding = {}
    for e in ev_rows:
        if e.finding_id is not None:
            summ = summarize_evidence(e.content)
            if summ:
                evidence_by_finding[e.finding_id] = summ  # last wins = most recent

    data = build_report_data(target, findings, chains, steps_by_chain, audits,
                             evidence_by_finding)
    # Real-world guard: check (best-effort) whether a WAF/IP block is fronting the
    # target, so an empty/thin report under a block is flagged, not mistaken for a
    # clean result. Benign canary, scope-guarded; never allowed to break the report.
    if waf_check:
        try:
            from app.services.waf import detect_protection
            data["waf_block"] = await asyncio.to_thread(detect_protection, target)
        except Exception:
            data["waf_block"] = None
    # WAF-effectiveness grade, if one was run for this target (latest wins). Stored as
    # a compact JSON payload in the gotestwaf-effectiveness ToolExecution row.
    waf_eff = (await db.execute(
        select(ToolExecution)
        .where(ToolExecution.tool_name == "gotestwaf-effectiveness",
               ToolExecution.target.like(like))
        .order_by(ToolExecution.id.desc()).limit(1)
    )).scalars().first()
    waf_eff_payload = None
    if waf_eff and waf_eff.summary:
        try:
            import json as _json_rep
            waf_eff_payload = _json_rep.loads(waf_eff.summary)
        except (ValueError, TypeError):
            waf_eff_payload = None

    if format == "json":
        if waf_eff_payload:
            data["waf_effectiveness"] = waf_eff_payload
        return data
    if format == "sarif":
        from app.services.report_generator import render_sarif
        return render_sarif(data)
    md = render_markdown(data)
    if waf_eff_payload:
        from app.services.report_generator import render_waf_effectiveness_md
        md = md + "\n\n" + render_waf_effectiveness_md(waf_eff_payload)
    return PlainTextResponse(md, media_type="text/markdown")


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
from app.services.poc_generator import build_chain_poc, make_poc_id, validate_poc as _validate_poc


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
    validation = _validate_poc(poc, steps)
    return {"poc_id": poc_id, "chain_id": chain_id, "validation": validation, **poc}


@app.post("/chains/{chain_id}/poc/validate")
async def validate_chain_poc(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Structurally validate the latest stored PoC for a chain (spec Module 7:
    validate_poc) — checks it is reproducible, not that it exploits anything."""
    poc = (await db.execute(
        select(PocScript).where(PocScript.chain_id == chain_id).order_by(PocScript.id.desc())
    )).scalars().first()
    if not poc:
        raise HTTPException(status_code=404, detail="No PoC stored for this chain; generate one first")
    steps = (await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )).scalars().all()
    verdict = _validate_poc({"title": poc.title, "content": poc.content}, steps)
    return {"poc_id": poc.poc_id, "chain_id": chain_id, **verdict}


@app.get("/chains/{chain_id}/hypothesis")
async def chain_hypothesis(chain_id: str, db: AsyncSession = Depends(get_db)):
    """Return the chain as the spec's hallucination-control envelope (Section 5.4):
    ai_hypothesis / confidence / evidence_ids[] / validation_required / suggested_chain.
    Makes explicit that the plan is a hypothesis for a human to validate."""
    from app.services.chain_planner import ChainResponse, ChainStep
    chain = (await db.execute(
        select(AttackChain).where(AttackChain.chain_id == chain_id)
    )).scalar_one_or_none()
    if not chain:
        raise HTTPException(status_code=404, detail="Chain not found")
    steps = (await db.execute(
        select(AttackChainStep).where(AttackChainStep.chain_id == chain_id)
        .order_by(AttackChainStep.step_number)
    )).scalars().all()
    cr = ChainResponse(
        target=chain.target, chain_id=chain.chain_id, objective=chain.objective,
        confidence="HYPOTHESIS",
        steps=[ChainStep(step_number=s.step_number, action=s.action or "",
                         tool_suggested=s.tool or "", reason=s.reason or "",
                         tool=s.tool, payload=s.payload, expected_output=s.expected_output,
                         success_criteria=s.success_criteria, bypass_technique=s.bypass_technique,
                         dependency=s.dependency, status=(s.status.value if hasattr(s.status, "value") else str(s.status)))
               for s in steps],
    )
    # Ground the hypothesis in this target's stored candidate findings (evidence ids).
    ev = (await db.execute(
        select(CandidateFinding.id).where(CandidateFinding.target.like(f"{chain.target}%"))
    )).scalars().all()
    return cr.to_hypothesis_envelope(evidence_ids=list(ev))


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


# --- Module 2: WhatWeb (tech fingerprint) + Masscan (fast port sweep) ---
@app.post("/scan/whatweb")
async def scan_whatweb(target: str, db: AsyncSession = Depends(get_db)):
    """WhatWeb technology fingerprint (recon). Uses the whatweb CLI, or a built-in
    HTTP fingerprinter when whatweb is unavailable. Findings persist for recon."""
    await _guard(db, "whatweb", target)
    t0 = _time.time()
    findings = await asyncio.to_thread(whatweb.execute, target)
    err = bool(findings and findings[0].get("error"))
    scan_id = str(uuid.uuid4())
    saved = 0
    if not err:
        for f in findings:
            db.add(CandidateFinding(
                scan_id=scan_id, target=target, source_tool="whatweb",
                alert_name=(f.get("name") or "technology")[:255],
                url=f.get("url", target), param=None, risk=Severity.INFO, confidence=None,
                owasp_category=classify(f), affected_urls_count=1,
                raw_evidence=f.get("message"), status=FindingStatus.HYPOTHESIS))
            saved += 1
    db.add(ToolExecution(tool_name="whatweb", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=saved,
                         summary=(findings[0]["error"] if err else f"{saved} technologies")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=findings[0]["error"])
    engine = findings[0].get("engine") if findings else None
    return {"target": target, "scan_id": scan_id, "engine": engine,
            "count": saved, "technologies": findings}


@app.post("/scan/masscan")
async def scan_masscan(target: str, ports: str = "1-1000", rate: int = 1000,
                       db: AsyncSession = Depends(get_db)):
    """Masscan fast port sweep (recon). Needs CAP_NET_RAW; returns a clear error if
    it cannot open raw sockets. Open ports persist as network Findings."""
    await _guard(db, "masscan", target)
    t0 = _time.time()
    findings = await asyncio.to_thread(masscan.execute, target, ports, rate)
    err = bool(findings and findings[0].get("error"))
    saved = 0
    if not err:
        for f in findings:
            if f.get("port") is None:
                continue
            db.add(Finding(host=f.get("host", target), port=int(f["port"]),
                           protocol=f.get("protocol", "tcp"),
                           service=f.get("service", "unknown"), domain="network"))
            saved += 1
    db.add(ToolExecution(tool_name="masscan", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=(findings[0]["error"] if err else f"{saved} open ports")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=findings[0]["error"])
    return {"target": target, "open_ports": saved, "ports": findings}


# --- Module 3: Schemathesis (OpenAPI property testing) + Nmap NSE ---
@app.post("/scan/schemathesis")
async def scan_schemathesis(schema_url: str, base_url: str | None = None,
                            max_examples: int = 20, db: AsyncSession = Depends(get_db)):
    """Schemathesis API testing from an OpenAPI/Swagger schema. Reports cleanly if
    the target serves only Swagger UI HTML (no machine-readable schema)."""
    await _guard(db, "schemathesis", schema_url)
    t0 = _time.time()
    findings = await asyncio.to_thread(schemathesis.execute, schema_url, base_url, max_examples)
    err = bool(findings and findings[0].get("error"))
    scan_id = str(uuid.uuid4())
    saved = 0
    if not err:
        from app.core.owasp import classify_api
        for f in findings:
            db.add(CandidateFinding(
                scan_id=scan_id, target=base_url or schema_url, source_tool="schemathesis",
                alert_name=(f.get("name") or "API issue")[:255],
                url=f.get("path") or schema_url, param=None, risk=Severity.MEDIUM, confidence=None,
                owasp_category=classify_api(f), affected_urls_count=1,
                raw_evidence=f.get("message"), status=FindingStatus.HYPOTHESIS))
            saved += 1
    db.add(ToolExecution(tool_name="schemathesis", target=schema_url,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=(findings[0]["error"] if err else f"{saved} API findings")[:500]))
    await db.commit()
    if err:
        return {"schema_url": schema_url, "skipped": True, "reason": findings[0]["error"],
                "count": 0, "findings": []}
    return {"schema_url": schema_url, "base_url": base_url, "scan_id": scan_id,
            "count": saved, "findings": findings}


@app.post("/scan/nmap/nse")
async def scan_nmap_nse(target: str, scripts: str = "safe",
                        ports: str = "80,443,3000,8080", db: AsyncSession = Depends(get_db)):
    """Nmap NSE (whitelisted safe/read-only scripts, e.g. http-security-headers,
    http-waf-detect). Script output persists as candidate findings."""
    await _guard(db, "nmap-nse", target)
    t0 = _time.time()
    findings = await asyncio.to_thread(nmap.execute_nse, target, scripts, ports)
    err = bool(findings and findings[0].get("error"))
    scan_id = str(uuid.uuid4())
    saved = 0
    if not err:
        for f in findings:
            db.add(CandidateFinding(
                scan_id=scan_id, target=target, source_tool="nmap-nse",
                alert_name=(f.get("name") or "nse")[:255],
                url=f"{target}:{f.get('port')}" if f.get("port") else target, param=None,
                risk=Severity.INFO, confidence=None, owasp_category=classify(f),
                affected_urls_count=1, raw_evidence=f.get("message"),
                status=FindingStatus.HYPOTHESIS))
            saved += 1
    db.add(ToolExecution(tool_name="nmap-nse", target=target,
                         status="ERROR" if err else "OK",
                         duration_ms=int((_time.time() - t0) * 1000), findings_count=saved,
                         summary=(findings[0]["error"] if err else f"{saved} NSE results")[:500]))
    await db.commit()
    if err:
        raise HTTPException(status_code=502, detail=findings[0]["error"])
    return {"target": target, "scripts": scripts, "scan_id": scan_id,
            "count": saved, "results": findings}


# --- Module 6: Firewall / WAF Bypass Intelligence ---
@app.post("/firewall/detect")
async def firewall_detect(target: str, db: AsyncSession = Depends(get_db)):
    """Detect/fingerprint a WAF/CDN fronting the target. Primary engine is wafw00f
    (150+ products); the built-in signature parser + benign canary supplement it.
    Detection only."""
    await _guard(db, "waf-detect", target)
    from app.services.waf import detect_protection
    from app.tools.wafw00f_adapter import Wafw00fAdapter
    t0 = _time.time()
    # wafw00f (thorough fingerprinting) + native detector (headers/canary) in parallel-ish.
    ww = await asyncio.to_thread(Wafw00fAdapter(scope_guard).execute, target)
    native = await asyncio.to_thread(detect_protection, target)

    ww_names = [d["waf"] for d in ww.get("detected", [])] if ww.get("ok") else []
    native_names = native.get("detected", []) if not native.get("error") else []
    all_names = sorted(set(ww_names) | set(native_names))
    protected = bool(all_names) or native.get("canary_reacted", False)
    result = {
        "target": target,
        "protected": protected,
        "detected": all_names,
        "engines": {
            "wafw00f": {"ok": ww.get("ok"), "detected": ww_names,
                        "error": ww.get("error")},
            "builtin": {"detected": native_names,
                        "canary_reacted": native.get("canary_reacted"),
                        "signals": native.get("signals", []),
                        "error": native.get("error")},
        },
        "note": "Detection/fingerprinting only; no bypass performed. Within authorized scope.",
    }
    db.add(ToolExecution(tool_name="waf-detect", target=target, status="OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=len(all_names),
                         summary=f"protected={protected} {all_names}"[:500]))
    await db.commit()
    return result


@app.post("/firewall/test-boundary")
async def firewall_test_boundary(target: str, param: Optional[str] = None,
                                 db: AsyncSession = Depends(get_db)):
    """Probe where a protection's filtering boundary is using benign detection
    probes (test_protection_boundary). Observational — no exploitation."""
    await _guard(db, "waf-boundary", target)
    from app.services.waf import test_protection_boundary
    t0 = _time.time()
    result = await asyncio.to_thread(test_protection_boundary, target, param)
    db.add(ToolExecution(tool_name="waf-boundary", target=target,
                         status="ERROR" if result.get("error") else "OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=result.get("blocked_count", 0),
                         summary=(result.get("error") or result.get("boundary", ""))[:500]))
    await db.commit()
    return result


@app.post("/firewall/adaptive-boundary")
async def firewall_adaptive_boundary(target: str, param: Optional[str] = None,
                                     categories: Optional[str] = None,
                                     inject: str = "both",
                                     db: AsyncSession = Depends(get_db)):
    """Semi-automated, non-destructive WAF-bypass test: for each blocked probe,
    try evasion encodings and report which slip past the WAF filter. Tests the
    query parameter AND the URL path (inject=query|path|both) — some WAFs only
    inspect one. 'bypassed' means the request was not blocked — NOT a confirmed
    vuln. `categories` is an optional CSV subset of: sqli,xss,lfi,rce,generic-sqli-union."""
    await _guard(db, "waf-adaptive", target)
    from app.services.waf import adaptive_boundary_test
    cats = [c.strip() for c in categories.split(",")] if categories else None
    t0 = _time.time()
    result = await asyncio.to_thread(adaptive_boundary_test, target, param, cats, inject)
    bypassed = sum(len(c.get("bypassed_techniques", [])) for c in result.get("classes", []))
    db.add(ToolExecution(tool_name="waf-adaptive", target=target,
                         status="ERROR" if result.get("error") else "OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=bypassed,
                         summary=(result.get("error")
                                  or f"any_bypass={result.get('any_bypass_found')}; "
                                     f"{bypassed} evasion(s) passed")[:500]))
    await db.commit()
    return result


@app.post("/firewall/rate-limit-test")
async def firewall_rate_limit_test(target: str, budget: int = 30, burst: int = 10,
                                   db: AsyncSession = Depends(get_db)):
    """Bounded, non-destructive DETECTION test: does the target's rate limiting hold,
    or can it be bypassed by presenting as a different client (spoofed X-Forwarded-For
    / X-Real-IP / True-Client-IP / CF-Connecting-IP / Forwarded / per-URL counter, …)?

    Reports a HYPOTHESIS finding (OWASP API4:2023) for human validation. Hard-capped
    at `budget` total requests (max 60); aborts immediately if the source IP is already
    edge-banned. NOT an evasion engine — it will not lift a WAF IP-ban, and must only
    be run within authorized scope and the program's rules."""
    await _guard(db, "waf-ratelimit", target)
    from app.services.waf import rate_limit_bypass_test
    t0 = _time.time()
    result = await asyncio.to_thread(rate_limit_bypass_test, target, budget, burst)
    status = "ERROR" if result.get("error") else "OK"
    summary = (result.get("error")
               or ("edge-banned: aborted" if result.get("aborted")
                   else f"rate_limited={result.get('rate_limited')} "
                        f"bypassable_via={result.get('bypassable_via', [])}"))
    db.add(ToolExecution(tool_name="waf-ratelimit", target=target, status=status,
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=len(result.get("bypassable_via", []) or []),
                         summary=str(summary)[:500]))
    await db.commit()
    return result


@app.post("/firewall/parser-differential")
async def firewall_parser_differential(target: str, param: Optional[str] = None,
                                       db: AsyncSession = Depends(get_db)):
    """Non-destructive DETECTION of WAF rule-logic gaps — places the WAF and backend
    disagree or a rule has a hole: HTTP Parameter Pollution (probe first vs last),
    method-override headers (X-HTTP-Method-Override / X-Original-URL), and the WAF's
    inspection size cutoff (payload buried behind benign padding). ~9 GET probes;
    reports HYPOTHESES to validate and report. Does NOT smuggle requests or bypass
    the WAF to the origin. Authorized scope only."""
    await _guard(db, "waf-parserdiff", target)
    from app.services.waf import parser_differential_probe
    t0 = _time.time()
    result = await asyncio.to_thread(parser_differential_probe, target, param)
    db.add(ToolExecution(tool_name="waf-parserdiff", target=target, status="OK",
                         duration_ms=int((_time.time() - t0) * 1000),
                         findings_count=len(result.get("findings", []) or []),
                         summary=("; ".join(result.get("findings", []))
                                  or "no rule-logic gap found")[:500]))
    await db.commit()
    return result


@app.post("/firewall/gotestwaf")
async def firewall_gotestwaf(target: str, waf_name: str = "generic",
                             http_client: str = "gohttp",
                             block_status_codes: Optional[str] = None,
                             block_regex: Optional[str] = None,
                             test_set: Optional[str] = None,
                             skip_block_check: bool = False,
                             db: AsyncSession = Depends(get_db)):
    """WAF *effectiveness* scoring via Wallarm GoTestWAF (containerised). Fires a large
    OWASP + community attack matrix and grades, per category, how much the WAF blocks
    vs. lets through, plus a false-positive score. Honours the engagement rate cap and
    identification header. Detection-only: a 'bypassed' payload is a WAF gap to
    validate, not a confirmed exploit.

    http_client=chrome impersonates Chrome's TLS to get past a client-fingerprint gate
    (set it when the default client is blocked at the edge). block_status_codes /
    block_regex tell the scorer how the WAF signals a block (default status 403)."""
    await _guard(db, "gotestwaf", target)
    from app.tools.gotestwaf_adapter import GoTestWafAdapter
    t0 = _time.time()
    result = await asyncio.to_thread(
        GoTestWafAdapter(scope_guard).execute, target, waf_name, http_client,
        block_status_codes, block_regex, test_set, skip_block_check)
    summ = result.get("summary") or {}
    db.add(ToolExecution(
        tool_name="gotestwaf", target=target,
        status="OK" if result.get("ok") else "ERROR",
        duration_ms=int((_time.time() - t0) * 1000),
        findings_count=summ.get("bypassed_total", 0) if result.get("ok") else 0,
        summary=(result.get("error")
                 or f"grade={summ.get('grade')} detection={summ.get('detection_score')}% "
                    f"fp={summ.get('false_positive_rate')}% "
                    f"bypassed={summ.get('bypassed_total')}")[:500]))
    await db.commit()
    return result


@app.post("/firewall/effectiveness")
async def firewall_effectiveness(target: str, http_client: str = "gohttp",
                                 block_status_codes: Optional[str] = None,
                                 block_regex: Optional[str] = None,
                                 test_set: Optional[str] = None,
                                 db: AsyncSession = Depends(get_db)):
    """WAF-effectiveness mode: a single graded assessment of how strong a WAF is.

    Pipeline: (1) detect + fingerprint the WAF (wafw00f + native) to name it and
    confirm something is actually in front of the target; (2) score it with GoTestWAF
    (feeding the detected name); (3) assemble one honest verdict + grade + weakest
    categories + sample bypasses + recommendations, and render a Markdown report.

    This is the WAF-focused counterpart to /orchestrate, allowed under SCAN_MODE=waf.
    Detection-only throughout."""
    import json as _json_eff
    await _guard(db, "waf-effectiveness", target)
    from app.services.waf import detect_protection
    from app.tools.wafw00f_adapter import Wafw00fAdapter
    from app.tools.gotestwaf_adapter import GoTestWafAdapter
    from app.services.report_generator import render_waf_effectiveness_md
    t0 = _time.time()

    # 1) Detect / fingerprint — name the WAF so the scorer labels its report.
    ww = await asyncio.to_thread(Wafw00fAdapter(scope_guard).execute, target)
    native = await asyncio.to_thread(detect_protection, target)
    ww_names = [d["waf"] for d in ww.get("detected", [])] if ww.get("ok") else []
    native_names = native.get("detected", []) if not native.get("error") else []
    names = sorted(set(ww_names) | set(native_names))
    protected = bool(names) or native.get("canary_reacted", False)
    waf_name = names[0] if names else "generic"

    # 2) Score.
    gtw = await asyncio.to_thread(
        GoTestWafAdapter(scope_guard).execute, target, waf_name, http_client,
        block_status_codes, block_regex, test_set, False)

    # 3) Assemble one verdict payload (shared shape for the renderer and the stored row).
    summ = gtw.get("summary") or {}
    payload = {
        "target": target,
        "waf": names,
        "protected": protected,
        "error": None if gtw.get("ok") else gtw.get("error"),
        "grade": summ.get("grade", "n/a"),
        "detection_score": summ.get("detection_score"),
        "legit_pass_score": summ.get("legit_pass_score"),
        "false_positive_rate": summ.get("false_positive_rate"),
        "bypassed_total": summ.get("bypassed_total", 0),
        "blanket_block": summ.get("blanket_block"),
        "inconclusive": summ.get("inconclusive"),
        "verdict": summ.get("verdict"),
        "warnings": summ.get("warnings", []),
        "recommendations": summ.get("recommendations", []),
        "weakest_categories": (summ.get("weakest_categories") or [])[:10],
        "top_bypassed_payloads": (summ.get("top_bypassed_payloads") or [])[:10],
    }
    report_md = render_waf_effectiveness_md(payload)

    db.add(ToolExecution(
        tool_name="gotestwaf-effectiveness", target=target,
        status="OK" if gtw.get("ok") else "ERROR",
        duration_ms=int((_time.time() - t0) * 1000),
        findings_count=payload.get("bypassed_total", 0),
        # Full payload (compact JSON) so GET /report can re-render the section later.
        summary=_json_eff.dumps(payload)))
    await db.commit()
    return {
        "target": target,
        "protected": protected,
        "waf": names,
        "detection": {
            "wafw00f": {"ok": ww.get("ok"), "detected": ww_names, "error": ww.get("error")},
            "builtin": {"detected": native_names,
                        "canary_reacted": native.get("canary_reacted")},
        },
        "scoring": gtw,
        "effectiveness": payload,
        "report_markdown": report_md,
    }


# --- In-tool engagement configuration (the "new target" template, served) --------
# Set the target/scope/mode from the running tool (dashboard or API) instead of the
# new-target.sh shell script. Writes .env (persist) AND applies in memory so it takes
# effect immediately: settings are read live everywhere, and scope_guard is reloaded
# in place (every adapter holds the same reference), so no restart is needed.
class EngagementConfigIn(BaseModel):
    name: Optional[str] = None            # label (shown in /health)
    scope: Optional[str] = None           # comma-sep hosts/CIDRs; "" = unrestricted
    target: Optional[str] = None          # primary target URL
    rps: Optional[int] = None             # rate cap req/s (0 = uncapped)
    header: Optional[str] = None          # identification header "Name: value"
    auth: Optional[str] = None            # auth header (secret; never echoed back)
    scan_mode: Optional[str] = None       # safe | waf | active
    safe_mode: Optional[bool] = None
    sast_roots: Optional[str] = None


def _engagement_profile() -> dict:
    """Current engagement snapshot for responses (never leaks the auth value)."""
    from app.core.engagement import describe
    return {"engagement": describe(), "scope": TEST_SCOPE or "*",
            "scope_unrestricted": scope_guard.unrestricted,
            "scan_mode": _scan_mode(), "safe_mode": settings.safe_mode}


@app.get("/engagement")
async def get_engagement():
    """The active engagement profile (same data /health carries, on its own route)."""
    return _engagement_profile()


@app.post("/engagement/configure")
async def configure_engagement(cfg: EngagementConfigIn, db: AsyncSession = Depends(get_db)):
    """Set the engagement target/scope/mode from inside the tool. Only the fields you
    send are changed (omit a field to leave it as-is; send "" to clear one). Persists
    to .env AND applies live — no restart. Only scan what you are authorized to."""
    changes: dict = {}

    def apply(env_key: str, attr: str, env_val: str, mem_val):
        changes[env_key] = env_val
        setattr(settings, attr, mem_val)

    if cfg.name is not None:
        apply("ENGAGEMENT_NAME", "engagement_name", cfg.name, cfg.name)
    if cfg.target is not None:
        apply("ENGAGEMENT_TARGET", "engagement_target", cfg.target, cfg.target)
    if cfg.rps is not None:
        apply("ENGAGEMENT_RPS", "engagement_rps", str(int(cfg.rps)), int(cfg.rps))
    if cfg.header is not None:
        apply("ENGAGEMENT_HEADER", "engagement_header", cfg.header, cfg.header)
    if cfg.auth is not None:
        apply("ENGAGEMENT_AUTH", "engagement_auth", cfg.auth, cfg.auth)
    if cfg.sast_roots is not None:
        apply("SAST_ALLOWED_ROOTS", "sast_allowed_roots", cfg.sast_roots, cfg.sast_roots)
    if cfg.scan_mode is not None:
        m = cfg.scan_mode.strip().lower()
        if m not in ("safe", "waf", "active"):
            raise HTTPException(status_code=422, detail="scan_mode must be safe|waf|active")
        apply("SCAN_MODE", "scan_mode", m, m)
    if cfg.safe_mode is not None:
        apply("SAFE_MODE", "safe_mode", "true" if cfg.safe_mode else "false", bool(cfg.safe_mode))
    if cfg.scope is not None:
        new_targets = [s.strip() for s in cfg.scope.split(",") if s.strip()]
        apply("ENGAGEMENT_SCOPE", "engagement_scope", cfg.scope, cfg.scope)
        scope_guard.reload(new_targets)      # rebuild in place -> live for every adapter
        TEST_SCOPE[:] = new_targets           # keep /health's view in sync

    if not changes:
        raise HTTPException(status_code=400, detail="no engagement fields supplied")

    # Persist to .env next to this file (so it survives a restart too).
    env_path = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), ".env")
    from app.core.env_writer import upsert_env
    written = await asyncio.to_thread(upsert_env, env_path, changes)

    db.add(AuditLog(event_type="CONFIGURE", target=settings.engagement_target or "-",
                    tool_name="engagement", result="ALLOWED",
                    reason="set " + ",".join(sorted(changes.keys()))))
    await db.commit()

    prof = _engagement_profile()
    prof.update({"updated": sorted(changes.keys()), "persisted_to_env": written,
                 "restart_required": False})
    return prof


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

    from app.services.agents import (ReconAgent, VulnAnalysisAgent, CorrelationAgent,
                                      ChainPlannerAgent, BypassAgent, PoCAgent, ReportAgent,
                                      ExploitAgent)
    from app.tools.httpx_adapter import HttpxAdapter

    t0 = _time.time()
    results = []

    recon = await asyncio.to_thread(ReconAgent(HttpxAdapter(scope_guard)).run, target)
    results.append(recon)

    findings = (await db.execute(
        select(CandidateFinding).where(CandidateFinding.target.like(f"{target}%"))
    )).scalars().all()
    results.append(VulnAnalysisAgent().run(findings))

    # Correlation engine: relate recon + the real findings into grounded, CVE-backed
    # attack-path hypotheses (persisted as source_tool='correlation' for /report). Kept
    # non-fatal — if the live CVE lookup is unreachable the step degrades to SKIPPED
    # rather than failing the whole engagement.
    corr_result = None
    try:
        corr_result = await _run_correlation(db, target)
    except Exception as _e:
        print(f"[orchestrate] correlation step skipped: {_e}", file=sys.stderr)
    results.append(CorrelationAgent().run(corr_result))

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

    # ExploitAgent: map this host's discovered nmap services to Metasploit modules and run
    # them in-chain. VERIFY-only (check/run, no payloads) unless exploitation is double-armed
    # (scan_mode==exploit AND MSF_AUTO_EXPLOIT). Non-fatal: SKIPPED if no services/modules.
    exploit_out = None
    try:
        from urllib.parse import urlparse as _up
        _host = (_up(target).hostname or target).split(":")[0] if "://" in target else \
                target.split(":")[0]
        svc_rows = (await db.execute(
            select(Finding).where(Finding.host == _host).order_by(Finding.id.desc()).limit(200)
        )).scalars().all()
        services = [{"host": f.host, "port": f.port, "service": f.service} for f in svc_rows]
        ea = ExploitAgent().run(metasploit, services, armed=_exploit_armed())
        results.append(ea)
        exploit_out = ea.data
        if ea.status == "OK" and ea.data:
            await _persist_msf_result(db, target, ea.data.get("results", []),
                                      armed=_exploit_armed())
    except Exception as _e:
        print(f"[orchestrate] exploit step skipped: {_e}", file=sys.stderr)

    # PoCAgent: draft + structurally validate a PoC from the freshly planned chain.
    # chain_id is set only inside the ca-success branch, so its truthiness implies
    # `ca` exists and produced a chain.
    if chain_id:
        pa = PoCAgent().run(ca.data, ca.data.steps)
        results.append(pa)
        if pa.status == "OK" and pa.data and pa.data.get("poc"):
            poc = pa.data["poc"]
            db.add(PocScript(poc_id=make_poc_id(), target=target, chain_id=chain_id,
                             title=poc["title"], language=poc["language"],
                             content=poc["content"]))
    else:
        results.append(PoCAgent().run(None, None))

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
