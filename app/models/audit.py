from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, DateTime, Text, func
from datetime import datetime
from app.models.finding import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_type: Mapped[str] = mapped_column(String(50))        # "SCOPE_CHECK", "RATE_LIMIT", "SCAN_WINDOW"
    target: Mapped[str] = mapped_column(String(255))
    tool_name: Mapped[str] = mapped_column(String(50), nullable=True)
    result: Mapped[str] = mapped_column(String(20))            # "ALLOWED" | "REJECTED"
    reason: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
