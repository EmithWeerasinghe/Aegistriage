"""Rolling 15-minute host telemetry context buffer and process-tree enricher."""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import asc, select
from sqlalchemy.orm import Session

from app.models import HostTelemetryEvent
from app.schemas import AlertIngestRequest, TelemetryIngestRequest
from app.services.prefilter import ensure_utc


def record_telemetry_event(db: Session, payload: TelemetryIngestRequest) -> HostTelemetryEvent:
    """Persist a host telemetry event into the rolling context buffer."""
    event = HostTelemetryEvent(
        host_id=payload.host_id,
        event_type=payload.event_type,
        timestamp=ensure_utc(payload.timestamp),
        process_name=payload.process_name,
        pid=payload.pid,
        ppid=payload.ppid,
        parent_process=payload.parent_process,
        command_line=payload.command_line,
        user=payload.user,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        dst_port=payload.dst_port,
        details=payload.details,
    )
    db.add(event)
    db.flush()
    return event


def record_telemetry_from_alert(db: Session, alert: AlertIngestRequest) -> None:
    """Extract process or network telemetry from an incoming alert if not already present."""
    ts = ensure_utc(alert.timestamp)
    if alert.process_name or alert.command_line:
        db.add(
            HostTelemetryEvent(
                host_id=alert.host_id,
                event_type="process_create",
                timestamp=ts,
                process_name=alert.process_name,
                pid=alert.pid,
                ppid=alert.ppid,
                parent_process=alert.parent_process,
                command_line=alert.command_line,
                user=alert.user,
                details={"source_rule": alert.rule_id, "from_alert": True},
            )
        )
    if alert.dst_ip:
        db.add(
            HostTelemetryEvent(
                host_id=alert.host_id,
                event_type="network_connect",
                timestamp=ts,
                process_name=alert.process_name,
                pid=alert.pid,
                user=alert.user,
                src_ip=alert.src_ip,
                dst_ip=alert.dst_ip,
                dst_port=alert.dst_port,
                details={"source_rule": alert.rule_id, "from_alert": True},
            )
        )
    elif alert.src_ip and "ssh" in alert.rule_description.lower():
        db.add(
            HostTelemetryEvent(
                host_id=alert.host_id,
                event_type="auth_event",
                timestamp=ts,
                user=alert.user,
                src_ip=alert.src_ip,
                details={
                    "description": alert.rule_description,
                    "source_rule": alert.rule_id,
                    "from_alert": True,
                },
            )
        )
    db.flush()


def build_host_context(
    db: Session,
    *,
    host_id: str,
    reference_time: datetime | None = None,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Build a rolling 15-minute host context snapshot (process tree, network, auth)."""
    ref = ensure_utc(reference_time)
    window_start = ref - timedelta(minutes=window_minutes)

    events = db.scalars(
        select(HostTelemetryEvent)
        .where(
            HostTelemetryEvent.host_id == host_id,
            HostTelemetryEvent.timestamp >= window_start,
            HostTelemetryEvent.timestamp <= ref + timedelta(seconds=5),
        )
        .order_by(asc(HostTelemetryEvent.timestamp), asc(HostTelemetryEvent.id))
    ).all()

    process_events: list[dict[str, Any]] = []
    outbound_connections: list[dict[str, Any]] = []
    auth_events: list[dict[str, Any]] = []

    for ev in events:
        ts_iso = ensure_utc(ev.timestamp).isoformat()
        if ev.event_type == "process_create":
            process_events.append(
                {
                    "timestamp": ts_iso,
                    "pid": ev.pid,
                    "ppid": ev.ppid,
                    "process_name": ev.process_name,
                    "parent_process": ev.parent_process,
                    "command_line": ev.command_line,
                    "user": ev.user,
                }
            )
        elif ev.event_type == "network_connect":
            outbound_connections.append(
                {
                    "timestamp": ts_iso,
                    "process_name": ev.process_name,
                    "pid": ev.pid,
                    "user": ev.user,
                    "src_ip": ev.src_ip,
                    "dst_ip": ev.dst_ip,
                    "dst_port": ev.dst_port,
                    "details": ev.details,
                }
            )
        elif ev.event_type == "auth_event":
            auth_events.append(
                {
                    "timestamp": ts_iso,
                    "user": ev.user,
                    "src_ip": ev.src_ip,
                    "details": ev.details,
                }
            )

    process_lineage = [
        f"{p.get('parent_process') or 'init'}({p.get('ppid') or '?'}) -> "
        f"{p.get('process_name') or 'unknown'}({p.get('pid') or '?'})"
        for p in process_events[-8:]
    ]

    summary = (
        f"Host {host_id} {window_minutes}m context: "
        f"{len(process_events)} process events, "
        f"{len(outbound_connections)} outbound network connections, "
        f"{len(auth_events)} authentication events."
    )

    return {
        "host_id": host_id,
        "window_minutes": window_minutes,
        "window_start": window_start.isoformat(),
        "window_end": ref.isoformat(),
        "total_events": len(events),
        "process_tree": process_events,
        "process_lineage": process_lineage,
        "outbound_connections": outbound_connections,
        "auth_events": auth_events,
        "summary": summary,
    }
