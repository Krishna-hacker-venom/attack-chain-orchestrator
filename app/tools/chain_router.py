from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.audit import AuditLog
from app.services.chain_planner import ChainPlanner
from app.services.chain_persistence import save_chain_to_db

def _to_web_format(f):
    sev = f.get("severity")
    return {
        "risk": sev,
        "alert_name": f.get("name"),
        "param": None,
        "url": f.get("location") or "",
    }

def build_chain_router(scope_guard, rate_limiter, get_db, build_asset_map):
    router = APIRouter(prefix="/assets", tags=["assets"])
    planner = ChainPlanner()

    async def audit(db, event, target, result, reason=None):
        db.add(AuditLog(event_type=event, target=target, tool_name="chain_from_assets",
                        result=result, reason=reason))
        await db.commit()

    @router.post("/chain")
    async def chain_from_assets(target: str, ports: str = "22,80,443,8080",
                                db: AsyncSession = Depends(get_db)):
        try:
            scope_guard.validate_or_raise(target)
        except Exception as e:
            await audit(db, "SCOPE_CHECK", target, "REJECTED", str(e)[:500])
            raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
        if not rate_limiter.allow("chain_from_assets", target):
            await audit(db, "RATE_LIMIT", target, "REJECTED", "rate limit exceeded")
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        await audit(db, "SCOPE_CHECK", target, "ALLOWED")

        asset_map = await build_asset_map(target, ports, db)
        hosts = asset_map["hosts"]

        high_med = []
        open_ports_note = []
        for host, data in hosts.items():
            for p in data.get("ports", []):
                open_ports_note.append(f"{host}:{p['port']}/{p['protocol']} ({p['service']})")
            for f in data.get("findings", []):
                sev = (f.get("severity") or "").lower()
                if sev in ("high", "medium"):
                    high_med.append(f)

        high_med.sort(key=lambda f: 0 if (f.get("severity") or "").lower() == "high" else 1)
        web_input = [_to_web_format(f) for f in high_med[:10]]

        chain = planner.generate_chain_from_web_findings(target, web_input)
        if chain:
            await save_chain_to_db(db, chain, target, source="assets_chain_router")
        return {
            "target": target,
            "open_ports_context": open_ports_note,
            "high_medium_findings_used": len(web_input),
            "chain": chain,
        }

    return router
