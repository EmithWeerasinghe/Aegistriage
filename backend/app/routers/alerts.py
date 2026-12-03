"""Alert ingestion, pre-filter gate, investigation, verdict, and rule-tuning endpoints."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.config import Settings, get_settings
from app.database import get_db
from app.models import Alert, TriageResult, TruePositiveSample
from app.schemas import (
    AlertDetailOut,
    AlertIngestRequest,
    AlertSummaryOut,
    RulePatchOut,
    RuleTuneRequest,
    VerdictUpdateRequest,
)
from app.services.audit import append_audit_log
from app.services.enricher import build_host_context, record_telemetry_from_alert
from app.services.hitl import stage_recommended_actions
from app.services.prefilter import ensure_utc, evaluate_prefilter
from app.services.rule_tuner import generate_rule_patch
from app.services.triage_engine import run_triage

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _to_summary(alert: Alert) -> AlertSummaryOut:
    pending_count = sum(1 for item in alert.approval_items if item.status == "PENDING")
    return AlertSummaryOut(
        id=alert.id,
        external_id=alert.external_id,
        host_id=alert.host_id,
        hostname=alert.hostname,
        source=alert.source,
        rule_id=alert.rule_id,
        rule_level=alert.rule_level,
        rule_description=alert.rule_description,
        prefilter_status=alert.prefilter_status,
        occurrence_count=alert.occurrence_count,
        analyst_verdict=alert.analyst_verdict,
        ground_truth_verdict=alert.ground_truth_verdict,
        status=alert.status,
        created_at=alert.created_at,
        last_seen_at=alert.last_seen_at,
        triage_result=alert.triage_result,
        pending_actions_count=pending_count,
    )


def _to_detail(alert: Alert) -> AlertDetailOut:
    pending_count = sum(1 for item in alert.approval_items if item.status == "PENDING")
    return AlertDetailOut(
        id=alert.id,
        external_id=alert.external_id,
        host_id=alert.host_id,
        hostname=alert.hostname,
        source=alert.source,
        rule_id=alert.rule_id,
        rule_level=alert.rule_level,
        rule_description=alert.rule_description,
        prefilter_status=alert.prefilter_status,
        occurrence_count=alert.occurrence_count,
        analyst_verdict=alert.analyst_verdict,
        ground_truth_verdict=alert.ground_truth_verdict,
        status=alert.status,
        created_at=alert.created_at,
        last_seen_at=alert.last_seen_at,
        triage_result=alert.triage_result,
        pending_actions_count=pending_count,
        raw_payload=alert.raw_payload,
        context_snapshot=alert.context_snapshot,
        approval_items=alert.approval_items,
        rule_patches=alert.rule_patches,
    )


def ingest_single_alert(
    db: Session,
    payload: AlertIngestRequest,
    settings: Settings,
) -> dict[str, Any]:
    """Core alert ingestion pipeline: telemetry capture -> prefilter -> enrich -> AI triage -> HITL stage."""
    event_time = ensure_utc(payload.timestamp)
    record_telemetry_from_alert(db, payload)

    outcome = evaluate_prefilter(
        db,
        payload,
        min_level=settings.prefilter_min_level,
        dedup_window_seconds=settings.dedup_window_seconds,
    )

    raw_dict = payload.model_dump(mode="json")
    ext_id = payload.external_id or f"alert-{uuid.uuid4().hex[:12]}"

    if outcome.disposition == "DROPPED_LOW_SEVERITY":
        dropped_alert = Alert(
            external_id=ext_id,
            host_id=payload.host_id,
            hostname=payload.hostname,
            source=payload.source,
            rule_id=payload.rule_id,
            rule_level=payload.rule_level,
            rule_description=payload.rule_description,
            fingerprint=outcome.fingerprint,
            prefilter_status="DROPPED_LOW_SEVERITY",
            occurrence_count=1,
            raw_payload=raw_dict,
            ground_truth_verdict=payload.ground_truth_verdict,
            status="DROPPED",
            created_at=event_time,
            last_seen_at=event_time,
        )
        db.add(dropped_alert)
        db.commit()
        db.refresh(dropped_alert)
        return {
            "disposition": "DROPPED_LOW_SEVERITY",
            "reason": outcome.reason,
            "llm_invoked": False,
            "alert": _to_detail(dropped_alert).model_dump(mode="json"),
        }

    if outcome.disposition == "DEDUPLICATED" and outcome.parent_alert is not None:
        parent = outcome.parent_alert
        parent.occurrence_count += 1
        parent.last_seen_at = max(ensure_utc(parent.last_seen_at), event_time)
        db.commit()
        db.refresh(parent)
        return {
            "disposition": "DEDUPLICATED",
            "reason": outcome.reason,
            "llm_invoked": False,
            "alert": _to_detail(parent).model_dump(mode="json"),
        }

    # Escalated alert: enrich with 15-min rolling host context and invoke structured AI triage
    context_snapshot = build_host_context(
        db,
        host_id=payload.host_id,
        reference_time=event_time,
        window_minutes=settings.context_window_minutes,
    )

    triage_output = run_triage(raw_dict, context_snapshot, settings)
    analysis = triage_output["analysis"]

    alert = Alert(
        external_id=ext_id,
        host_id=payload.host_id,
        hostname=payload.hostname,
        source=payload.source,
        rule_id=payload.rule_id,
        rule_level=payload.rule_level,
        rule_description=payload.rule_description,
        fingerprint=outcome.fingerprint,
        prefilter_status="ESCALATED",
        occurrence_count=1,
        raw_payload=raw_dict,
        context_snapshot=context_snapshot,
        ground_truth_verdict=payload.ground_truth_verdict,
        status="TRIAGED",
        created_at=event_time,
        last_seen_at=event_time,
    )
    db.add(alert)
    db.flush()

    triage_row = TriageResult(
        alert_id=alert.id,
        verdict=analysis.verdict,
        confidence=analysis.confidence,
        mitre_techniques=[t.model_dump() for t in analysis.mitre_techniques],
        attack_timeline=[s.model_dump() for s in analysis.attack_timeline],
        reasoning=analysis.reasoning,
        recommended_actions=[a.model_dump() for a in analysis.recommended_actions],
        provider_mode=triage_output["provider_mode"],
        model_name=triage_output["model_name"],
        prompt_tokens=triage_output["prompt_tokens"],
        completion_tokens=triage_output["completion_tokens"],
        total_tokens=triage_output["total_tokens"],
        latency_ms=triage_output["latency_ms"],
    )
    db.add(triage_row)

    # HITL boundary: stage actions as PENDING (never auto-execute)
    stage_recommended_actions(
        db,
        alert_id=alert.id,
        actions=analysis.recommended_actions,
    )

    append_audit_log(
        db,
        event_type="ALERT_TRIAGED",
        actor=f"ai-engine:{triage_output['provider_mode']}",
        entity_type="alert",
        entity_id=str(alert.id),
        payload={
            "verdict": analysis.verdict,
            "confidence": analysis.confidence,
            "staged_actions_count": len(analysis.recommended_actions),
            "total_tokens": triage_output["total_tokens"],
        },
    )
    db.commit()
    db.refresh(alert)
    return {
        "disposition": "ESCALATED",
        "reason": outcome.reason,
        "llm_invoked": True,
        "alert": _to_detail(alert).model_dump(mode="json"),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def ingest_alert(
    payload: AlertIngestRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Ingest a Wazuh/Sysmon JSON alert through the pre-filter, enricher, and AI triage pipeline."""
    return ingest_single_alert(db, payload, settings)


@router.get("", response_model=list[AlertSummaryOut])
def list_alerts(
    prefilter_status: str = Query(default="ESCALATED"),
    verdict: str | None = Query(default=None),
    alert_status: str | None = Query(default=None, alias="status"),
    min_level: int | None = Query(default=None, ge=0, le=15),
    host_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[AlertSummaryOut]:
    """List alerts for the live SOC triage queue with optional filters."""
    stmt = (
        select(Alert)
        .options(joinedload(Alert.triage_result), joinedload(Alert.approval_items))
        .order_by(desc(Alert.id))
        .limit(limit)
    )
    if prefilter_status != "ALL":
        stmt = stmt.where(Alert.prefilter_status == prefilter_status)
    if alert_status:
        stmt = stmt.where(Alert.status == alert_status)
    if min_level is not None:
        stmt = stmt.where(Alert.rule_level >= min_level)
    if host_id:
        stmt = stmt.where(Alert.host_id == host_id)

    rows = db.scalars(stmt).unique().all()
    results: list[AlertSummaryOut] = []
    search_lower = search.strip().lower() if search else None

    for row in rows:
        if verdict and (row.triage_result is None or row.triage_result.verdict != verdict):
            continue
        if search_lower:
            haystack = " ".join(
                [
                    row.host_id,
                    row.hostname,
                    row.rule_id,
                    row.rule_description,
                    str(row.raw_payload.get("command_line") or ""),
                    str(row.raw_payload.get("process_name") or ""),
                ]
            ).lower()
            if search_lower not in haystack:
                continue
        results.append(_to_summary(row))

    return results


@router.get("/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)) -> AlertDetailOut:
    """Get full alert details, 15m host context snapshot, triage result, actions, and patches."""
    alert = db.scalar(
        select(Alert)
        .where(Alert.id == alert_id)
        .options(
            joinedload(Alert.triage_result),
            joinedload(Alert.approval_items),
            joinedload(Alert.rule_patches),
        )
    )
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")
    return _to_detail(alert)


@router.post("/{alert_id}/verdict", response_model=AlertDetailOut)
def set_analyst_verdict(
    alert_id: int,
    body: VerdictUpdateRequest,
    db: Session = Depends(get_db),
) -> AlertDetailOut:
    """Record analyst verdict confirmation or override for Precision/Recall and Agreement Rate."""
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found.")

    alert.analyst_verdict = body.verdict
    if body.verdict == "FALSE_POSITIVE":
        alert.status = "DISMISSED"
    elif body.verdict == "BENIGN_TRUE_POSITIVE":
        alert.status = "DISMISSED"

    if body.verdict == "TRUE_POSITIVE":
        scenario_id = f"analyst-tp-{alert.external_id}"
        existing_sample = db.scalar(
            select(TruePositiveSample).where(TruePositiveSample.scenario_id == scenario_id)
        )
        if existing_sample is None:
            mitre_id = "T1059"
            if alert.triage_result and alert.triage_result.mitre_techniques:
                mitre_id = alert.triage_result.mitre_techniques[0].get("id", "T1059")
            db.add(
                TruePositiveSample(
                    scenario_id=scenario_id,
                    title=alert.rule_description,
                    mitre_id=mitre_id,
                    alert_payload=alert.raw_payload,
                )
            )

    append_audit_log(
        db,
        event_type="ANALYST_VERDICT_RECORDED",
        actor=body.analyst,
        entity_type="alert",
        entity_id=str(alert.id),
        payload={"analyst_verdict": body.verdict},
    )
    db.commit()
    return get_alert_detail(alert_id, db)


@router.post("/{alert_id}/tune", response_model=RulePatchOut)
def tune_alert_as_false_positive(
    alert_id: int,
    body: RuleTuneRequest,
    db: Session = Depends(get_db),
) -> RulePatchOut:
    """Mark alert as FALSE_POSITIVE, generate Wazuh XML + Sigma filter, and run TP regression."""
    patch = generate_rule_patch(
        db,
        alert_id=alert_id,
        analyst=body.analyst,
        justification=body.justification,
    )
    return RulePatchOut.model_validate(patch)
