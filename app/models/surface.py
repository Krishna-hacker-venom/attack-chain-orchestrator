"""
app/models/surface.py

Two spec-Section-6 tables that were previously only approximated in memory /
folded into other tables:

  * attack_surfaces   — a persisted snapshot of a target's asset/surface map
                        (hosts -> ports / web / findings), previously in-memory only.
  * validated_findings — findings an analyst has explicitly VALIDATED, promoted out
                        of candidate_findings so the confirmed set is a first-class,
                        queryable record (candidate_findings keeps the full HYPOTHESIS
                        history; this table is the human-attested subset).

Both share the common Base, so Base.metadata.create_all() creates them on startup.
"""

from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, Integer, Text, DateTime, Enum, func
from datetime import datetime

from app.models.finding import Base, Severity


class AttackSurface(Base):
    """A persisted asset/surface-map snapshot for a target (JSON in `surface`)."""
    __tablename__ = "attack_surfaces"

    id: Mapped[int] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    endpoint_count: Mapped[int] = mapped_column(Integer, default=0)
    surface: Mapped[str] = mapped_column(Text)  # JSON blob of the full map
    source: Mapped[str] = mapped_column(String(50), default="asset_map")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class ValidatedFinding(Base):
    """An analyst-confirmed finding, promoted from candidate_findings."""
    __tablename__ = "validated_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    candidate_finding_id: Mapped[int] = mapped_column(Integer, index=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    source_tool: Mapped[str] = mapped_column(String(50), nullable=True)
    alert_name: Mapped[str] = mapped_column(String(255))
    url: Mapped[str] = mapped_column(Text, nullable=True)
    param: Mapped[str] = mapped_column(String(255), nullable=True)
    risk: Mapped[Severity] = mapped_column(Enum(Severity), nullable=True)
    owasp_category: Mapped[str] = mapped_column(String(50), nullable=True)
    validated_by: Mapped[str] = mapped_column(String(100), default="analyst")
    note: Mapped[str] = mapped_column(Text, nullable=True)
    validated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
