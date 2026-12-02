"""Módulo 5: Interfaz REST en FastAPI y gestor de auditorías en segundo plano."""

from app.api.dependencies import get_app_settings, get_job_manager
from app.api.exceptions import ApiModuleError, ScanNotFoundError, ScanNotReadyError
from app.api.job_manager import ScanJobManager
from app.api.routes_health import router as health_router
from app.api.routes_scans import router as scans_router

__all__ = [
    "ApiModuleError",
    "ScanJobManager",
    "ScanNotFoundError",
    "ScanNotReadyError",
    "get_app_settings",
    "get_job_manager",
    "health_router",
    "scans_router",
]
