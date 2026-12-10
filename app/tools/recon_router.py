import asyncio
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.audit import AuditLog

def build_recon_router(scope_guard, rate_limiter, get_db, httpx_adapter, subfinder_adapter):
    router = APIRouter(prefix="/recon", tags=["recon"])

    async def audit(db, event, target, tool, result, reason=None):
        db.add(AuditLog(event_type=event, target=target, tool_name=tool,
                        result=result, reason=reason))
        await db.commit()

    async def gate(db, tool, target):
        try:
            scope_guard.validate_or_raise(target)
        except Exception as e:
            await audit(db, "SCOPE_CHECK", target, tool, "REJECTED", str(e)[:500])
            raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
        if not rate_limiter.allow(tool, target):
            await audit(db, "RATE_LIMIT", target, tool, "REJECTED", "rate limit exceeded")
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        await audit(db, "SCOPE_CHECK", target, tool, "ALLOWED")

    @router.post("/httpx")
    async def recon_httpx(target: str, db: AsyncSession = Depends(get_db)):
        await gate(db, "httpx", target)
        findings = await asyncio.to_thread(httpx_adapter.execute, target)
        return {"target": target, "count": len(findings), "findings": findings}

    @router.post("/subfinder")
    async def recon_subfinder(domain: str, db: AsyncSession = Depends(get_db)):
        await gate(db, "subfinder", domain)
        findings = await asyncio.to_thread(subfinder_adapter.execute, domain)
        in_scope = [f for f in findings if f.get("in_scope")]
        return {"domain": domain, "total": len(findings),
                "in_scope": len(in_scope), "findings": findings}

    return router
