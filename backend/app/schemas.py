"""Pydantic v2 request, response, and strict AI triage schemas."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


VerdictType = Literal["TRUE_POSITIVE", "BENIGN_TRUE_POSITIVE", "FALSE_POSITIVE"]
PrefilterStatus = Literal["ESCALATED", "DROPPED_LOW_SEVERITY", "DEDUPLICATED"]
ActionType = Literal["isolate_host", "kill_pid", "block_ip", "disable_user", "collect_forensics"]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class MitreTechnique(BaseModel):
    """MITRE ATT&CK technique reference."""

    id: str = Field(..., min_length=2, description="Technique ID e.g. T1059.001")
    name: str = Field(..., min_length=2)
    tactic: str = Field(..., min_length=2)


class TimelineStep(BaseModel):
    """Chronological event in the host activity breakdown."""

    timestamp: str
    event: str
    evidence_field: str


class RecommendedAction(BaseModel):
    """Advisory containment or investigation action staged for HITL approval."""

    action_type: ActionType
    target: str = Field(..., min_length=1)
    description: str = Field(..., min_length=3)
    risk_level: RiskLevel = "HIGH"


class TriageAnalysis(BaseModel):
    """Strict JSON schema enforced on all AI triage outputs."""

    model_config = ConfigDict(extra="forbid")

    verdict: VerdictType
    confidence: float = Field(..., ge=0.0, le=1.0)
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    attack_timeline: list[TimelineStep] = Field(default_factory=list)
    reasoning: str = Field(..., min_length=10)
    recommended_actions: list[RecommendedAction] = Field(default_factory=list)


class AlertIngestRequest(BaseModel):
    """Wazuh/Sysmon-style alert ingestion payload."""

    external_id: str | None = None
    timestamp: datetime | None = None
    host_id: str = Field(..., min_length=1)
    hostname: str = "unknown-host"
    source: str = "wazuh"
    rule_id: str = Field(..., min_length=1)
    rule_level: int = Field(..., ge=0, le=15)
    rule_description: str = Field(..., min_length=1)
    process_name: str | None = None
    parent_process: str | None = None
    pid: int | None = None
    ppid: int | None = None
    command_line: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    mitre_hint: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    ground_truth_verdict: VerdictType | None = None
    raw_data: dict[str, Any] = Field(default_factory=dict)


class TelemetryIngestRequest(BaseModel):
    """Host telemetry event ingested into the rolling 15-minute context buffer."""

    host_id: str = Field(..., min_length=1)
    event_type: Literal["process_create", "network_connect", "auth_event"]
    timestamp: datetime | None = None
    process_name: str | None = None
    pid: int | None = None
    ppid: int | None = None
    parent_process: str | None = None
    command_line: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class TriageResultOut(BaseModel):
    """Serialized AI triage result with token and latency telemetry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    verdict: VerdictType
    confidence: float
    mitre_techniques: list[MitreTechnique]
    attack_timeline: list[TimelineStep]
    reasoning: str
    recommended_actions: list[RecommendedAction]
    provider_mode: str
    model_name: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    latency_ms: float
    created_at: datetime


class ApprovalItemOut(BaseModel):
    """Serialized HITL approval queue item."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    action_type: str
    target: str
    description: str
    risk_level: str
    status: str
    decided_by: str | None = None
    decision_note: str | None = None
    execution_result: str | None = None
    decided_at: datetime | None = None
    created_at: datetime


class RulePatchOut(BaseModel):
    """Serialized Wazuh/Sigma rule patch and regression report."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: int
    wazuh_rule_id: int
    parent_rule_id: str
    wazuh_xml: str
    sigma_yaml: str
    unified_diff: str
    regression_passed: bool
    tested_tp_count: int
    blocked_tp_ids: list[str]
    created_by: str
    created_at: datetime


class AlertSummaryOut(BaseModel):
    """Compact alert row for the live SOC triage queue."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    external_id: str
    host_id: str
    hostname: str
    source: str
    rule_id: str
    rule_level: int
    rule_description: str
    prefilter_status: str
    occurrence_count: int
    analyst_verdict: str | None = None
    ground_truth_verdict: str | None = None
    status: str
    created_at: datetime
    last_seen_at: datetime
    triage_result: TriageResultOut | None = None
    pending_actions_count: int = 0


class AlertDetailOut(AlertSummaryOut):
    """Full alert investigation record including raw payload, context, actions, and patches."""

    raw_payload: dict[str, Any]
    context_snapshot: dict[str, Any] | None = None
    approval_items: list[ApprovalItemOut] = Field(default_factory=list)
    rule_patches: list[RulePatchOut] = Field(default_factory=list)


class ActionDecisionRequest(BaseModel):
    """Explicit analyst decision on a staged containment action."""

    analyst: str = Field(default="senior-soc-analyst", min_length=2)
    note: str = Field(default="Reviewed telemetry and approved containment.")


class VerdictUpdateRequest(BaseModel):
    """Analyst verdict confirmation or override."""

    verdict: VerdictType
    analyst: str = Field(default="senior-soc-analyst", min_length=2)


class RuleTuneRequest(BaseModel):
    """Request to mark an alert as False Positive and synthesize a regression-tested rule patch."""

    analyst: str = Field(default="detection-engineer", min_length=2)
    justification: str = Field(
        default="Verified benign administrative automation via host process tree."
    )


class AuditLogOut(BaseModel):
    """Serialized immutable audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    event_type: str
    actor: str
    entity_type: str
    entity_id: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class MetricsOut(BaseModel):
    """Live SOC performance & detection quality telemetry."""

    total_ingested: int
    escalated_count: int
    dropped_low_severity_count: int
    deduplicated_count: int
    noise_reduction_pct: float
    mean_time_to_triage_ms: float
    precision: float
    recall: float
    f1_score: float
    analyst_agreement_rate: float
    evaluated_samples_count: int
    pending_approvals_count: int
    executed_containments_count: int
    rule_patches_count: int
    total_tokens_used: int
