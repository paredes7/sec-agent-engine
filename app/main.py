"""Punto de entrada ASGI de FastAPI para sec-agent-engine."""

from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.job_manager import ScanJobManager
from app.api.routes_health import router as health_router
from app.api.routes_scans import router as scans_router
from app.config import Settings, get_settings


def create_app(
    settings: Optional[Settings] = None,
    job_manager: Optional[ScanJobManager] = None,
) -> FastAPI:
    """Fábrica de la aplicación FastAPI con ciclo de vida limpio e inyección configurable."""
    active_settings = settings or get_settings()
    active_manager = job_manager or ScanJobManager(settings=active_settings)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.settings = active_settings
        application.state.job_manager = active_manager
        try:
            yield
        finally:
            await active_manager.shutdown()

    application = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        description=(
            "Microservicio autónomo de pruebas de seguridad web basado en OWASP Top 10 "
            "(SQLi y XSS) guiado por contexto."
        ),
        lifespan=lifespan,
    )
    application.state.settings = active_settings
    application.state.job_manager = active_manager

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(health_router)
    application.include_router(scans_router)
    return application


app = create_app()
