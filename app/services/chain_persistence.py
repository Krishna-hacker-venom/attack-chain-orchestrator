import re
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.chain import AttackChain, AttackChainStep, ChainStatus, StepStatus

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


async def grounded_cve_ids(db: AsyncSession, target: str) -> set:
    """The REAL CVE ids for this target: the ones real tools / live CVE-lookups actually
    recorded in stored findings' evidence (scanner templates + the correlation engine).
    Any CVE the planner cites outside this set is treated as hallucinated. On any error
    -> empty set, i.e. strip every cited CVE (the safe, anti-hallucination default)."""
    try:
        from app.models.finding import CandidateFinding
        rows = (await db.execute(
            select(CandidateFinding.raw_evidence)
            .where(CandidateFinding.target.like(f"{target}%"))
        )).scalars().all()
    except Exception:
        return set()
    ids: set = set()
    for ev in rows:
        if ev:
            ids.update(_CVE_RE.findall(ev))
    return ids


async def save_chain_to_db(db: AsyncSession, chain, target: str, source: str = "groq"):
    """Generated attack chain (ChainPlanner ka ChainResponse) ko attack_chains +
    chain_steps tables mein save karta hai. Commit caller karega.

    Before persisting, the chain is grounded against the target's REAL CVE set: any
    CVE id the LLM invented is stripped, so no hallucinated CVE reaches the DB/report
    (both the step rows AND the stored YAML)."""
    if not chain or not chain.steps:
        return
    # Anti-hallucination grounding (single chokepoint for every persisted chain).
    from app.services.chain_planner import scrub_chain_cves
    scrub_chain_cves(chain, await grounded_cve_ids(db, target))
    ac = AttackChain(
        chain_id=chain.chain_id,
        target=target,
        objective=chain.objective,
        source=source,
        status=ChainStatus.HYPOTHESIS,
        raw_yaml=chain.to_yaml(),
    )
    db.add(ac)
    for st in chain.steps:
        db.add(AttackChainStep(
            chain_id=chain.chain_id,
            step_number=st.step_number,
            action=st.action,
            tool=st.tool or st.tool_suggested,
            payload=st.payload,
            expected_output=st.expected_output,
            success_criteria=st.success_criteria,
            bypass_technique=st.bypass_technique,
            dependency=st.dependency,
            reason=st.reason,
            status=StepStatus.PENDING,
        ))
