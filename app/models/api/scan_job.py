"""Modelos de estado de trabajos asíncronos, salud y respuestas REST."""

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.agent import ScanSummary


def utc_now() -> datetime:
    """Retorna marca temporal UTC con zona horaria explícita."""
    return datetime.now(timezone.utc)


class ScanJobState(str, Enum):
    """Ciclo de vida de una auditoría ejecutada en segundo plano."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ScanCreateResponse(BaseModel):
    """Respuesta inmediata 202 Accepted al encolar un escaneo."""

    model_config = ConfigDict(str_strip_whitespace=True)

    scan_id: str
    status: ScanJobState
    message: str


class ScanStatusResponse(BaseModel):
    """Estado y progreso en tiempo real consultado vía GET /api/v1/scans/{id}/status."""

    model_config = ConfigDict(str_strip_whitespace=True)

    scan_id: str
    status: ScanJobState
    progress_percentage: int = Field(default=0, ge=0, le=100)
    current_endpoint: Optional[str] = None
    endpoints_completed: int = Field(default=0, ge=0)
    endpoints_total: int = Field(default=0, ge=0)
    findings_count: int = Field(default=0, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    error: Optional[str] = None


class ScanJobRecord(BaseModel):
    """Registro interno del trabajo que vincula su estado en vivo con el reporte final."""

    status_info: ScanStatusResponse
    summary: Optional[ScanSummary] = None


class HealthResponse(BaseModel):
    """Respuesta del endpoint GET /health."""

    status: str
    service: str
    version: str
    llm_provider: str
    llm_model: str
    active_scans: int = Field(default=0, ge=0)
