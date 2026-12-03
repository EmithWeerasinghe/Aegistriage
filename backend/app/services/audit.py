"""Append-only, SHA-256 hash-chained immutable audit logging."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.models import AuditLog


GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    event_type: str,
    actor: str,
    entity_type: str,
    entity_id: str,
    payload: dict[str, Any],
    created_at_iso: str,
) -> str:
    # Each entry's hash covers the previous entry's hash, so the records form a chain anchored at
    # GENESIS_HASH. Editing or deleting any past row changes its hash and breaks every hash after it,
    # which verify_audit_chain detects by recomputing the chain. Canonical JSON (sorted keys, fixed
    # separators) keeps the hash reproducible regardless of dict ordering.
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_type": event_type,
            "actor": actor,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "payload": payload,
            "created_at": created_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    *,
    event_type: str,
    actor: str,
    entity_type: str,
    entity_id: str,
    payload: dict[str, Any],
) -> AuditLog:
    """Append an immutable, hash-chained audit record."""
    latest = db.scalar(select(AuditLog).order_by(desc(AuditLog.id)).limit(1))
    prev_hash = latest.entry_hash if latest else GENESIS_HASH
    created_at = datetime.now(timezone.utc)
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        event_type=event_type,
        actor=actor,
        entity_type=entity_type,
        entity_id=str(entity_id),
        payload=payload,
        created_at_iso=created_at.isoformat(),
    )
    entry = AuditLog(
        event_type=event_type,
        actor=actor,
        entity_type=entity_type,
        entity_id=str(entity_id),
        payload=payload,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> bool:
    """Verify hash-chain integrity across all audit log records."""
    entries = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return False
        created = entry.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        recomputed = _compute_entry_hash(
            prev_hash=entry.prev_hash,
            event_type=entry.event_type,
            actor=entry.actor,
            entity_type=entry.entity_type,
            entity_id=entry.entity_id,
            payload=entry.payload,
            created_at_iso=created.isoformat(),
        )
        if entry.entry_hash != recomputed:
            return False
        expected_prev = entry.entry_hash
    return True
