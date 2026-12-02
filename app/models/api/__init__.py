"""Modelos de dominio del Módulo 5 (Contratos REST FastAPI)."""

from app.models.api.scan_job import (
    HealthResponse,
    ScanCreateResponse,
    ScanJobRecord,
    ScanJobState,
    ScanStatusResponse,
    utc_now,
)
from app.models.api.scan_request import ScanCreateRequest

__all__ = [
    "HealthResponse",
    "ScanCreateRequest",
    "ScanCreateResponse",
    "ScanJobRecord",
    "ScanJobState",
    "ScanStatusResponse",
    "utc_now",
]
