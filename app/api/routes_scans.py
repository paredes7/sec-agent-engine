"""Endpoints REST para iniciar, monitorear, reportar y cancelar auditorías."""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from app.agent import AgentModuleError
from app.api.dependencies import get_job_manager
from app.api.exceptions import ScanNotFoundError, ScanNotReadyError
from app.api.job_manager import ScanJobManager
from app.models import (
    ScanCreateRequest,
    ScanCreateResponse,
    ScanStatusResponse,
    ScanSummary,
    SourceFormat,
)
from app.parsers import ContextParseError

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])


def _submit_or_422(
    job_manager: ScanJobManager, request: ScanCreateRequest
) -> ScanCreateResponse:
    """Envía el trabajo al gestor y traduce errores de contrato a HTTP 422."""
    try:
        job_status = job_manager.submit_scan(request)
    except (ContextParseError, AgentModuleError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    return ScanCreateResponse(
        scan_id=job_status.scan_id,
        status=job_status.status,
        message="Auditoría encolada en segundo plano correctamente.",
    )


@router.post(
    "",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Iniciar auditoría desde payload JSON",
)
async def create_scan(
    payload: ScanCreateRequest,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanCreateResponse:
    """Valida el contrato enviado y despacha una auditoría asíncrona no bloqueante."""
    return _submit_or_422(job_manager, payload)


@router.post(
    "/upload",
    response_model=ScanCreateResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Iniciar auditoría subiendo archivo OpenAPI o Markdown",
)
async def upload_and_create_scan(
    file: UploadFile = File(...),
    target_url: Optional[str] = Form(default=None),
    use_heuristic: bool = Form(default=False),
    enable_time_based: bool = Form(default=False),
    use_playwright: bool = Form(default=False),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanCreateResponse:
    """Recibe un archivo .yaml/.yml/.json/.md y lanza la auditoría en segundo plano."""
    raw_bytes = await file.read()
    try:
        spec_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="El archivo debe estar codificado en UTF-8.",
        ) from exc

    ext = Path(file.filename or "").suffix.lower()
    fmt = SourceFormat.MARKDOWN if ext in {".md", ".markdown"} else SourceFormat.OPENAPI

    request_model = ScanCreateRequest(
        spec_content=spec_text,
        source_format=fmt,
        target_url=target_url,
        use_heuristic=use_heuristic,
        enable_time_based=enable_time_based,
        use_playwright=use_playwright,
    )
    return _submit_or_422(job_manager, request_model)


@router.get(
    "/{scan_id}/status",
    response_model=ScanStatusResponse,
    summary="Consultar progreso en vivo de la auditoría",
)
async def get_scan_status(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanStatusResponse:
    """Retorna porcentaje completado, endpoint actual y estado del trabajo."""
    try:
        return job_manager.get_status(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/{scan_id}/report",
    response_model=ScanSummary,
    summary="Obtener reporte final consolidado (ScanSummary)",
)
async def get_scan_report(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanSummary:
    """Devuelve hallazgos, certeza CWE/CVSS y trazas ReAct al completar la auditoría."""
    try:
        return job_manager.get_report(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScanNotReadyError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post(
    "/{scan_id}/cancel",
    response_model=ScanStatusResponse,
    summary="Cancelar una auditoría en ejecución",
)
async def cancel_scan(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanStatusResponse:
    """Detiene de forma segura la tarea asíncrona de auditoría."""
    try:
        return await job_manager.cancel_scan(scan_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
