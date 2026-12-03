"""Rule patches and immutable audit log endpoints."""

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, RulePatch
from app.schemas import AuditLogOut, RulePatchOut
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/api", tags=["rules-and-audit"])


@router.get("/rules", response_model=list[RulePatchOut])
def list_rule_patches(db: Session = Depends(get_db)) -> list[RulePatchOut]:
    """List all generated Wazuh/Sigma rule patches and regression check outcomes."""
    rows = db.scalars(select(RulePatch).order_by(desc(RulePatch.id))).all()
    return [RulePatchOut.model_validate(r) for r in rows]


@router.get("/audit")
def list_audit_logs(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return immutable audit log entries and cryptographic hash-chain validity."""
    rows = db.scalars(select(AuditLog).order_by(desc(AuditLog.id)).limit(200)).all()
    return {
        "chain_valid": verify_audit_chain(db),
        "entries": [AuditLogOut.model_validate(r).model_dump(mode="json") for r in rows],
    }
