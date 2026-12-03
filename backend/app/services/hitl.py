"""Strict Human-in-the-Loop (HITL) containment boundary and approval queue service."""

from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models import Alert, ApprovalQueueItem
from app.schemas import RecommendedAction
from app.services.audit import append_audit_log


def stage_recommended_actions(
    db: Session,
    *,
    alert_id: int,
    actions: list[RecommendedAction],
) -> list[ApprovalQueueItem]:
    """Stage LLM-recommended containment actions as PENDING in approval_queue (never auto-executed)."""
    staged: list[ApprovalQueueItem] = []
    for action in actions:
        item = ApprovalQueueItem(
            alert_id=alert_id,
            action_type=action.action_type,
            target=action.target,
            description=action.description,
            risk_level=action.risk_level,
            status="PENDING",
        )
        db.add(item)
        staged.append(item)
    db.flush()
    return staged


def approve_and_execute_action(
    db: Session,
    *,
    action_id: int,
    analyst: str,
    note: str,
) -> ApprovalQueueItem:
    """Explicit analyst approval gate required before containment can be executed."""
    item = db.get(ApprovalQueueItem, action_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval queue item {action_id} not found.",
        )
    if item.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action {action_id} is already finalized with status {item.status}.",
        )

    now = datetime.now(timezone.utc)
    item.status = "EXECUTED"
    item.decided_by = analyst
    item.decision_note = note
    item.decided_at = now
    item.execution_result = (
        f"[HITL-VERIFIED] Dispatched {item.action_type} against target '{item.target}' "
        f"under analyst authorization '{analyst}'."
    )

    alert = db.get(Alert, item.alert_id)
    if alert is not None and item.action_type in ("isolate_host", "kill_pid", "block_ip", "disable_user"):
        alert.status = "CONTAINED"
        if alert.analyst_verdict is None:
            alert.analyst_verdict = "TRUE_POSITIVE"

    append_audit_log(
        db,
        event_type="CONTAINMENT_APPROVED_AND_EXECUTED",
        actor=analyst,
        entity_type="approval_queue",
        entity_id=str(item.id),
        payload={
            "alert_id": item.alert_id,
            "action_type": item.action_type,
            "target": item.target,
            "note": note,
            "execution_result": item.execution_result,
        },
    )
    db.commit()
    db.refresh(item)
    return item


def reject_action(
    db: Session,
    *,
    action_id: int,
    analyst: str,
    note: str,
) -> ApprovalQueueItem:
    """Reject a staged containment action and record an immutable audit entry."""
    item = db.get(ApprovalQueueItem, action_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval queue item {action_id} not found.",
        )
    if item.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Action {action_id} is already finalized with status {item.status}.",
        )

    item.status = "REJECTED"
    item.decided_by = analyst
    item.decision_note = note
    item.decided_at = datetime.now(timezone.utc)
    item.execution_result = f"Rejected by analyst '{analyst}': {note}"

    append_audit_log(
        db,
        event_type="CONTAINMENT_REJECTED",
        actor=analyst,
        entity_type="approval_queue",
        entity_id=str(item.id),
        payload={
            "alert_id": item.alert_id,
            "action_type": item.action_type,
            "target": item.target,
            "note": note,
        },
    )
    db.commit()
    db.refresh(item)
    return item
