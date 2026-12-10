from sqlalchemy.ext.asyncio import AsyncSession
from app.models.chain import AttackChain, AttackChainStep, ChainStatus, StepStatus


async def save_chain_to_db(db: AsyncSession, chain, target: str, source: str = "groq"):
    """Generated attack chain (ChainPlanner ka ChainResponse) ko attack_chains +
    chain_steps tables mein save karta hai. Commit caller karega."""
    if not chain or not chain.steps:
        return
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
