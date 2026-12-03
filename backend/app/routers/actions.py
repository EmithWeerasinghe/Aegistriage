"""HITL approval queue endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ApprovalQueueItem
from app.schemas import ActionDecisionRequest, ApprovalItemOut
from app.services.hitl import approve_and_execute_action, reject_action

router = APIRouter(prefix="/api/actions", tags=["actions"])


@router.get("", response_model=list[ApprovalItemOut])
def list_actions(
    status_filter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[ApprovalItemOut]:
    """List staged containment actions in the HITL approval queue."""
    stmt = select(ApprovalQueueItem).order_by(desc(ApprovalQueueItem.id))
    if status_filter:
        stmt = stmt.where(ApprovalQueueItem.status == status_filter)
    rows = db.scalars(stmt).all()
    return [ApprovalItemOut.model_validate(r) for r in rows]


@router.post("/{action_id}/approve", response_model=ApprovalItemOut)
def approve_action(
    action_id: int,
    body: ActionDecisionRequest | None = None,
    db: Session = Depends(get_db),
) -> ApprovalItemOut:
    """Explicitly approve and execute a staged containment action."""
    req = body or ActionDecisionRequest()
    item = approve_and_execute_action(
        db,
        action_id=action_id,
        analyst=req.analyst,
        note=req.note,
    )
    return ApprovalItemOut.model_validate(item)


@router.post("/{action_id}/reject", response_model=ApprovalItemOut)
def reject_staged_action(
    action_id: int,
    body: ActionDecisionRequest | None = None,
    db: Session = Depends(get_db),
) -> ApprovalItemOut:
    """Reject a staged containment action without executing."""
    req = body or ActionDecisionRequest(note="Rejected by SOC analyst.")
    item = reject_action(
        db,
        action_id=action_id,
        analyst=req.analyst,
        note=req.note,
    )
    return ApprovalItemOut.model_validate(item)
