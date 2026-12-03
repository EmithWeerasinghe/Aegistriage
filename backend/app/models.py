"""SQLAlchemy ORM models for AegisTriage."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class Alert(Base):
    """Ingested Wazuh/Sysmon security alert and pre-filter disposition."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    external_id: Mapped[str] = mapped_column(String(128), index=True)
    host_id: Mapped[str] = mapped_column(String(128), index=True)
    hostname: Mapped[str] = mapped_column(String(256), default="unknown-host")
    source: Mapped[str] = mapped_column(String(64), default="wazuh")
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_level: Mapped[int] = mapped_column(Integer, index=True)
    rule_description: Mapped[str] = mapped_column(String(512))
    fingerprint: Mapped[str] = mapped_column(String(128), index=True)
    prefilter_status: Mapped[str] = mapped_column(String(32), index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    context_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analyst_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ground_truth_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    triage_result: Mapped["TriageResult | None"] = relationship(
        back_populates="alert", uselist=False, cascade="all, delete-orphan"
    )
    approval_items: Mapped[list["ApprovalQueueItem"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )
    rule_patches: Mapped[list["RulePatch"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan"
    )


class HostTelemetryEvent(Base):
    """Rolling 15-minute host telemetry buffer event (process, network, auth)."""

    __tablename__ = "host_telemetry_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host_id: Mapped[str] = mapped_column(String(128), index=True)
    event_type: Mapped[str] = mapped_column(String(32), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ppid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    parent_process: Mapped[str | None] = mapped_column(String(256), nullable=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class TriageResult(Base):
    """Structured AI triage analysis linked to an escalated alert."""

    __tablename__ = "triage_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), unique=True, index=True)
    verdict: Mapped[str] = mapped_column(String(32), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    mitre_techniques: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    attack_timeline: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    reasoning: Mapped[str] = mapped_column(Text)
    recommended_actions: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    provider_mode: Mapped[str] = mapped_column(String(32))
    model_name: Mapped[str] = mapped_column(String(128))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    alert: Mapped["Alert"] = relationship(back_populates="triage_result")


class ApprovalQueueItem(Base):
    """HITL-gated containment action awaiting explicit analyst approval."""

    __tablename__ = "approval_queue"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    action_type: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(256))
    description: Mapped[str] = mapped_column(Text)
    risk_level: Mapped[str] = mapped_column(String(32), default="HIGH")
    status: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_result: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    alert: Mapped["Alert"] = relationship(back_populates="approval_items")


class RulePatch(Base):
    """Auto-generated Wazuh local_rules.xml exception and Sigma filter with regression result."""

    __tablename__ = "rule_patches"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), index=True)
    wazuh_rule_id: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    parent_rule_id: Mapped[str] = mapped_column(String(64))
    wazuh_xml: Mapped[str] = mapped_column(Text)
    sigma_yaml: Mapped[str] = mapped_column(Text)
    unified_diff: Mapped[str] = mapped_column(Text)
    regression_passed: Mapped[bool] = mapped_column(Boolean, default=True)
    tested_tp_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_tp_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(128), default="soc-analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    alert: Mapped["Alert"] = relationship(back_populates="rule_patches")


class AuditLog(Base):
    """Append-only, hash-chained immutable audit log."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    actor: Mapped[str] = mapped_column(String(128))
    entity_type: Mapped[str] = mapped_column(String(64))
    entity_id: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class TruePositiveSample(Base):
    """Stored TRUE_POSITIVE samples used for regression checks during rule tuning."""

    __tablename__ = "true_positive_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scenario_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(256))
    mitre_id: Mapped[str] = mapped_column(String(32))
    alert_payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
