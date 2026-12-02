"""Proveedores de inyección de dependencias para los routers de FastAPI."""

from fastapi import Request

from app.api.job_manager import ScanJobManager
from app.config import Settings, get_settings


def get_app_settings(request: Request) -> Settings:
    """Obtiene la configuración activa desde app.state o el singleton cacheado."""
    state_settings = getattr(request.app.state, "settings", None)
    return state_settings if state_settings is not None else get_settings()


def get_job_manager(request: Request) -> ScanJobManager:
    """Obtiene el gestor de trabajos en segundo plano desde app.state."""
    manager = getattr(request.app.state, "job_manager", None)
    if manager is None:
        manager = ScanJobManager(settings=get_app_settings(request))
        request.app.state.job_manager = manager
    return manager
