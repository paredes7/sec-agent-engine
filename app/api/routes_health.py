"""Endpoint de salud y diagnóstico operativo del microservicio."""

from fastapi import APIRouter, Depends

from app.api.dependencies import get_app_settings, get_job_manager
from app.api.job_manager import ScanJobManager
from app.config import Settings
from app.models import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Estado de salud del servicio")
async def health_check(
    settings: Settings = Depends(get_app_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> HealthResponse:
    """Reporta disponibilidad del motor, proveedor LLM configurado y escaneos activos."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        llm_provider=settings.llm_provider,
        llm_model=settings.llm_model,
        active_scans=job_manager.active_scan_count(),
    )
