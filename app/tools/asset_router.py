import asyncio
import socket
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.audit import AuditLog

def _host_of(value):
    if not value:
        return None
    v = str(value)
    if "://" not in v:
        v = "//" + v
    return urlparse(v).hostname

def _pick(obj, *names):
    for n in names:
        val = getattr(obj, n, None)
        if val is not None:
            return val
    return None

def _sev(v):
    return getattr(v, 'value', v) if v is not None else None

def build_asset_router(scope_guard, rate_limiter, get_db, nmap_adapter, httpx_adapter):
    router = APIRouter(prefix="/assets", tags=["assets"])

    async def audit(db, event, target, result, reason=None):
        db.add(AuditLog(event_type=event, target=target, tool_name="asset_map",
                        result=result, reason=reason))
        await db.commit()

    @router.post("/map")
    async def build_map(target: str, ports: str = "22,80,443,8080",
                        include_findings: bool = True,
                        db: AsyncSession = Depends(get_db)):
        try:
            scope_guard.validate_or_raise(target)
        except Exception as e:
            await audit(db, "SCOPE_CHECK", target, "REJECTED", str(e)[:500])
            raise HTTPException(status_code=403, detail=f"Out of scope: {e}")
        if not rate_limiter.allow("asset_map", target):
            await audit(db, "RATE_LIMIT", target, "REJECTED", "rate limit exceeded")
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        await audit(db, "SCOPE_CHECK", target, "ALLOWED")

        parsed = urlparse(target if "://" in target else "//" + target)
        host = parsed.hostname
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            ip = host
        url = target if "://" in target else f"http://{host}"
        port_list = set(p.strip() for p in ports.split(",") if p.strip())
        if parsed.port:
            port_list.add(str(parsed.port))
        ports_str = ",".join(sorted(port_list, key=int))

        nmap_res, httpx_res = await asyncio.gather(
            asyncio.to_thread(nmap_adapter.execute, host, ports_str),
            asyncio.to_thread(httpx_adapter.execute, url),
        )

        hosts, errors = {}, []
        def entry(h):
            h = host if h == ip else h
            return hosts.setdefault(h, {"ports": [], "web": [], "findings": []})

        for r in nmap_res:
            if "error" in r:
                errors.append({"source": "nmap", "error": r["error"]})
                continue
            entry(r["host"])["ports"].append(
                {"port": r["port"], "protocol": r["protocol"], "service": r["service"]})
        for r in httpx_res:
            if "error" in r:
                errors.append({"source": "httpx", "error": r["error"]})
                continue
            entry(_host_of(r.get("url")) or host)["web"].append(r)
        entry(host)  # target hamesha map mein ho

        findings_note = None
        if include_findings:
            try:
                from app.models.finding import CandidateFinding as Finding
                rows = (await db.execute(select(Finding))).scalars().all()
                for f in rows:
                    ref = _pick(f, "url", "target", "host", "endpoint")
                    h = _host_of(ref)
                    h = host if h == ip else h
                    if h in hosts and len(hosts[h]["findings"]) < 50:
                        hosts[h]["findings"].append({
                            "id": _pick(f, "id"),
                            "name": _pick(f, "alert_name", "name"),
                            "severity": _sev(_pick(f, "risk", "severity")),
                            "owasp": _pick(f, "owasp_category"),
                            "confidence": _pick(f, "confidence"),
                            "location": ref,
                        })
            except Exception as e:
                findings_note = f"findings skipped: {type(e).__name__}"

        summary = {
            "hosts": len(hosts),
            "open_ports": sum(len(v["ports"]) for v in hosts.values()),
            "web_endpoints": sum(len(v["web"]) for v in hosts.values()),
            "findings": sum(len(v["findings"]) for v in hosts.values()),
        }
        return {"target": target, "summary": summary, "hosts": hosts,
                "errors": errors, "note": findings_note}

    return router
