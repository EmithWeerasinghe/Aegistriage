"""Host telemetry ingestion and 15-minute rolling context inspection endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.schemas import TelemetryIngestRequest
from app.services.enricher import build_host_context, record_telemetry_event

router = APIRouter(prefix="/api/telemetry", tags=["telemetry"])


@router.post("", status_code=status.HTTP_201_CREATED)
def ingest_telemetry(
    payload: TelemetryIngestRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ingest host process, network, or auth telemetry into the 15-minute rolling buffer."""
    ev = record_telemetry_event(db, payload)
    db.commit()
    return {"id": ev.id, "host_id": ev.host_id, "event_type": ev.event_type}


@router.get("/{host_id}")
def get_host_context(
    host_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    """Retrieve the current rolling 15-minute host context snapshot."""
    return build_host_context(
        db,
        host_id=host_id,
        window_minutes=settings.context_window_minutes,
    )
