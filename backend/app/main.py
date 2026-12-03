"""AegisTriage FastAPI application entrypoint."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import SessionLocal, init_db
from app.routers import actions, alerts, metrics, rules, telemetry
from app.services.corpus import seed_tp_corpus


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and seed baseline TRUE_POSITIVE regression corpus."""
    init_db()
    with SessionLocal() as db:
        seed_tp_corpus(db)
    yield


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="Human-in-the-Loop AI SIEM Triage & Rule-Tuning Workbench",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(alerts.router)
    app.include_router(actions.router)
    app.include_router(telemetry.router)
    app.include_router(rules.router)
    app.include_router(metrics.router)

    @app.get("/api/health")
    def healthcheck():
        return {
            "status": "ok",
            "service": settings.app_name,
            "triage_mode": settings.triage_mode,
        }

    return app


app = create_app()
