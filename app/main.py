import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy import select
import uuid

from app.core.database import engine, get_db
from app.models.finding import Base, Finding, CandidateFinding, FindingStatus, Severity
from app.core.scope_guard import ScopeGuard
from app.tools.nmap_adapter import NmapAdapter

from app.services.chain_planner import ChainPlanner
from app.services.finding_correlator import correlate_and_filter
from app.services.zap_adapter import ZapAdapter



@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    await engine.dispose()


app = FastAPI(title="Attack Chain Orchestrator", lifespan=lifespan)

TEST_SCOPE = ["127.0.0.1/32", "localhost"]
scope_guard = ScopeGuard(TEST_SCOPE)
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
    return {"status": "ok"}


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
async def trigger_zap_scan(target: str, background_tasks: BackgroundTasks):
    scope_guard.validate_or_raise(target)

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
                    status=FindingStatus.HYPOTHESIS,
                )
                db.add(cf)
            await db.commit()

        # Sirf High/Medium ko chain planner ko bhejo
        chain = None
        if result["to_chain_plan"]:
            planner = ChainPlanner()
            chain = planner.generate_chain_from_web_findings(target, result["to_chain_plan"])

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