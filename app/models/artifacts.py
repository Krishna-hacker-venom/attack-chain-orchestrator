"""
app/models/artifacts.py

Evidence and PoC-script tables (spec Section 6: `evidence`, `poc_scripts`).
Both share the common Base, so Base.metadata.create_all() on startup creates
them automatically (they are new tables, not column changes).
"""

from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, Integer, Text, DateTime, func
from datetime import datetime

from app.models.finding import Base


class Evidence(Base):
    """A captured piece of evidence with a SHA-256 integrity hash."""
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(64), index=True, unique=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    chain_id: Mapped[str] = mapped_column(String(64), index=True, nullable=True)
    step_number: Mapped[int] = mapped_column(Integer, nullable=True)
    finding_id: Mapped[int] = mapped_column(Integer, nullable=True)
    source_tool: Mapped[str] = mapped_column(String(50), nullable=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    content: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class PocScript(Base):
    """A generated proof-of-concept for a chain or finding."""
    __tablename__ = "poc_scripts"

    id: Mapped[int] = mapped_column(primary_key=True)
    poc_id: Mapped[str] = mapped_column(String(64), index=True, unique=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    chain_id: Mapped[str] = mapped_column(String(64), index=True, nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    language: Mapped[str] = mapped_column(String(20), default="markdown")  # markdown/http/bash
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
