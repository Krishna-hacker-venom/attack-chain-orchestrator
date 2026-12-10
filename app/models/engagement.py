"""
app/models/engagement.py

Remaining spec Section-6 tables: projects / scope_assets / authorizations (DB-backed
scope & authorization, spec Module 1) and tool_executions (per-run audit of each
tool invocation). New tables -> auto-created by Base.metadata.create_all().
"""

from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy import String, Integer, Text, DateTime, Boolean, func
from datetime import datetime

from app.models.finding import Base


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), index=True, unique=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class ScopeAsset(Base):
    __tablename__ = "scope_assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), index=True)
    asset: Mapped[str] = mapped_column(String(255))           # host / CIDR / URL
    asset_type: Mapped[str] = mapped_column(String(20), default="url")  # url/host/cidr
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class Authorization(Base):
    __tablename__ = "authorizations"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), index=True)
    authorized_by: Mapped[str] = mapped_column(String(255))   # who attests authorization
    reference: Mapped[str] = mapped_column(String(255), nullable=True)  # program/PO/ticket ref
    rps_limit: Mapped[int] = mapped_column(Integer, nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())


class ToolExecution(Base):
    __tablename__ = "tool_executions"
    id: Mapped[int] = mapped_column(primary_key=True)
    tool_name: Mapped[str] = mapped_column(String(50), index=True)
    target: Mapped[str] = mapped_column(String(255), index=True)
    status: Mapped[str] = mapped_column(String(20))           # OK / ERROR / BLOCKED
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=True)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())
