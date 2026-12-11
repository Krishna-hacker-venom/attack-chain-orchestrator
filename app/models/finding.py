from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import String, Integer, DateTime, Text, Enum, func
from datetime import datetime
import enum


class Base(DeclarativeBase):
    pass


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10))
    service: Mapped[str] = mapped_column(String(100))
    domain: Mapped[str] = mapped_column(String(50), default="network")
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class FindingStatus(str, enum.Enum):
    HYPOTHESIS = "HYPOTHESIS"
    VALIDATED = "VALIDATED"
    REJECTED = "REJECTED"


class Severity(str, enum.Enum):
    INFO = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class CandidateFinding(Base):
    __tablename__ = "candidate_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    source_tool: Mapped[str] = mapped_column(String(50))          # "zap"
    alert_name: Mapped[str] = mapped_column(String(255))          # "CSP Header Not Set"
    url: Mapped[str] = mapped_column(Text)
    param: Mapped[str] = mapped_column(String(255), nullable=True)
    risk: Mapped[Severity] = mapped_column(Enum(Severity))
    confidence: Mapped[str] = mapped_column(String(20), nullable=True)
    owasp_category: Mapped[str] = mapped_column(String(50), nullable=True)
    affected_urls_count: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus), default=FindingStatus.HYPOTHESIS
    )
    raw_evidence: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())