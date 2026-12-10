from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, Integer, DateTime, Text, Enum, ForeignKey, func
from datetime import datetime
import enum
from app.models.finding import Base


class ChainStatus(str, enum.Enum):
    HYPOTHESIS = "HYPOTHESIS"
    VALIDATED = "VALIDATED"
    FAILED = "FAILED"
    ABANDONED = "ABANDONED"


class StepStatus(str, enum.Enum):
    PENDING = "PENDING"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


class AttackChain(Base):
    """Ek generated attack chain ka top-level record (spec ka chain_id/target/objective/confidence)."""
    __tablename__ = "attack_chains"

    id: Mapped[int] = mapped_column(primary_key=True)
    chain_id: Mapped[str] = mapped_column(String(64), index=True, unique=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    objective: Mapped[str] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(50), default="groq")  # kis planner/model ne banaya
    status: Mapped[ChainStatus] = mapped_column(Enum(ChainStatus), default=ChainStatus.HYPOTHESIS)
    raw_yaml: Mapped[str] = mapped_column(Text, nullable=True)  # poora generated YAML, audit/export ke liye
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class AttackChainStep(Base):
    """Ek chain ke andar ek step. Naam 'ChainStep' nahi rakha kyunki wo naam
    app/services/chain_planner.py mein already ek Pydantic model ke liye use ho raha hai."""
    __tablename__ = "chain_steps"

    id: Mapped[int] = mapped_column(primary_key=True)
    chain_id: Mapped[str] = mapped_column(String(64), ForeignKey("attack_chains.chain_id"), index=True)
    step_number: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(Text)
    tool: Mapped[str] = mapped_column(String(100), nullable=True)
    payload: Mapped[str] = mapped_column(Text, nullable=True)
    expected_output: Mapped[str] = mapped_column(Text, nullable=True)
    success_criteria: Mapped[str] = mapped_column(Text, nullable=True)
    bypass_technique: Mapped[str] = mapped_column(Text, nullable=True)
    dependency: Mapped[str] = mapped_column(String(50), nullable=True)  # e.g. "step_1"
    reason: Mapped[str] = mapped_column(Text, nullable=True)            # current LLM ka "reason" field, backward-compat
    status: Mapped[StepStatus] = mapped_column(Enum(StepStatus), default=StepStatus.PENDING)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
