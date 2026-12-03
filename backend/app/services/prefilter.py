"""Deterministic pre-filter gate for low-severity noise dropping and 5-min deduplication."""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.models import Alert
from app.schemas import AlertIngestRequest, PrefilterStatus


def ensure_utc(dt: datetime | None) -> datetime:
    """Normalize naive or aware datetime to timezone-aware UTC."""
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_alert_fingerprint(alert: AlertIngestRequest) -> str:
    """Compute a deterministic deduplication key across host, rule, process, command, and network."""
    # Hash normalized (trimmed, lowercased) identity fields rather than the raw alert so that
    # semantically identical repeats collapse within the dedup window. Volatile fields (PID, TID,
    # timestamp, event ID) are deliberately excluded: a storm of the same activity differs only in
    # those, and including them would defeat deduplication.
    parts = [
        alert.host_id.strip().lower(),
        alert.rule_id.strip().lower(),
        (alert.process_name or "").strip().lower(),
        (alert.command_line or "").strip().lower(),
        (alert.user or "").strip().lower(),
        (alert.src_ip or "").strip().lower(),
        (alert.dst_ip or "").strip().lower(),
    ]
    raw = "|".join(parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


@dataclass
class PrefilterOutcome:
    """Result of deterministic pre-filter evaluation."""

    disposition: PrefilterStatus
    fingerprint: str
    parent_alert: Alert | None = None
    reason: str = ""


def evaluate_prefilter(
    db: Session,
    alert_req: AlertIngestRequest,
    *,
    min_level: int = 5,
    dedup_window_seconds: int = 300,
) -> PrefilterOutcome:
    """Drop low-severity noise (level < 5) and deduplicate alerts within a 5-minute window."""
    fingerprint = compute_alert_fingerprint(alert_req)
    event_time = ensure_utc(alert_req.timestamp)

    if alert_req.rule_level < min_level:
        return PrefilterOutcome(
            disposition="DROPPED_LOW_SEVERITY",
            fingerprint=fingerprint,
            reason=f"Rule level {alert_req.rule_level} is below threshold {min_level}.",
        )

    cutoff = event_time - timedelta(seconds=dedup_window_seconds)
    existing = db.scalar(
        select(Alert)
        .where(
            Alert.fingerprint == fingerprint,
            Alert.prefilter_status == "ESCALATED",
        )
        .order_by(desc(Alert.created_at))
        .limit(1)
    )

    if existing is not None:
        window_anchor = ensure_utc(existing.created_at)
        if cutoff <= window_anchor <= event_time + timedelta(seconds=60):
            return PrefilterOutcome(
                disposition="DEDUPLICATED",
                fingerprint=fingerprint,
                parent_alert=existing,
                reason=(
                    f"Duplicate alert within {dedup_window_seconds}s window; "
                    f"merged into Alert #{existing.id}."
                ),
            )

    return PrefilterOutcome(
        disposition="ESCALATED",
        fingerprint=fingerprint,
        reason="Passed pre-filter gate; escalated for host context enrichment and AI triage.",
    )
