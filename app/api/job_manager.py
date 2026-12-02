"""Gestor asíncrono de auditorías en segundo plano (Background Jobs)."""

import asyncio
from typing import Dict, Optional
from uuid import uuid4

import httpx

from app.agent import (
    HeuristicLLMAdapter,
    LLMPort,
    SecurityAgentOrchestrator,
    create_llm_adapter,
)
from app.api.exceptions import ScanNotFoundError, ScanNotReadyError
from app.config import Settings, get_settings
from app.core import AsyncSecurityHttpClient
from app.models import (
    ApiContextSpec,
    ScanCreateRequest,
    ScanJobRecord,
    ScanJobState,
    ScanStatusResponse,
    ScanSummary,
)
from app.models.api import utc_now
from app.parsers import ContextParseError, load_api_context_from_text
from app.verifiers import PlaywrightDomRunner
from app.verifiers.xss import DomExecutionPort


class ScanJobManager:
    """Administra la ejecución no bloqueante, progreso y cancelación de auditorías."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        llm_override: Optional[LLMPort] = None,
        dom_runner: Optional[DomExecutionPort] = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._transport = transport
        self._llm_override = llm_override
        self._dom_runner = dom_runner
        self._jobs: Dict[str, ScanJobRecord] = {}
        self._tasks: Dict[str, asyncio.Task[None]] = {}

    def submit_scan(self, request: ScanCreateRequest) -> ScanStatusResponse:
        """Valida el contrato, crea el trabajo en PENDING y lo lanza en segundo plano."""
        spec = load_api_context_from_text(request.spec_content, request.source_format)
        target_url = (request.target_url or spec.base_url or "").strip().rstrip("/")
        if not target_url:
            raise ContextParseError(
                "Debe especificar 'target_url' o declarar 'servers' en el contrato."
            )

        llm = self._resolve_llm(request)
        scan_id = uuid4().hex
        status = ScanStatusResponse(
            scan_id=scan_id,
            status=ScanJobState.PENDING,
            progress_percentage=0,
            endpoints_total=len(spec.endpoints),
        )
        self._jobs[scan_id] = ScanJobRecord(status_info=status)
        task = asyncio.create_task(
            self._execute_scan(scan_id, spec, request, target_url, llm),
            name=f"sec-agent-scan-{scan_id}",
        )
        self._tasks[scan_id] = task
        return status

    def _resolve_llm(self, request: ScanCreateRequest) -> LLMPort:
        """Selecciona el proveedor LLM respetando overrides y modo heurístico."""
        if self._llm_override is not None:
            return self._llm_override
        if request.use_heuristic:
            return HeuristicLLMAdapter(include_time_based=request.enable_time_based)
        return create_llm_adapter(self._settings)

    async def _execute_scan(
        self,
        scan_id: str,
        spec: ApiContextSpec,
        request: ScanCreateRequest,
        target_url: str,
        llm: LLMPort,
    ) -> None:
        """Ejecuta el ciclo completo Módulos 1->2->3->4 dentro de la tarea asíncrona."""
        record = self._jobs[scan_id]
        record.status_info.status = ScanJobState.RUNNING
        record.status_info.updated_at = utc_now()

        dom_runner = self._dom_runner or (PlaywrightDomRunner() if request.use_playwright else None)

        def _on_progress(op_key: str, idx: int, total: int) -> None:
            info = record.status_info
            info.current_endpoint = op_key
            info.endpoints_completed = max(0, idx - 1)
            info.progress_percentage = min(99, int(((idx - 1) / max(1, total)) * 100))
            info.updated_at = utc_now()

        try:
            async with AsyncSecurityHttpClient(
                timeout_seconds=self._settings.http_timeout_seconds,
                max_concurrency=self._settings.http_max_concurrency,
                transport=self._transport,
            ) as client:
                orchestrator = SecurityAgentOrchestrator(
                    client=client,
                    llm=llm,
                    dom_runner=dom_runner,
                    max_steps_per_param=request.max_steps_per_param,
                    baseline_samples=request.baseline_samples,
                    sleep_seconds=self._settings.sqli_sleep_seconds,
                )
                summary = await orchestrator.run_scan(
                    spec=spec,
                    base_url_override=target_url,
                    scan_id=scan_id,
                    progress_callback=_on_progress,
                )

            record.summary = summary
            record.status_info.status = ScanJobState.COMPLETED
            record.status_info.progress_percentage = 100
            record.status_info.endpoints_completed = len(spec.endpoints)
            record.status_info.current_endpoint = None
            record.status_info.findings_count = len(summary.findings)
            record.status_info.updated_at = utc_now()
        except asyncio.CancelledError:
            record.status_info.status = ScanJobState.CANCELLED
            record.status_info.error = "Auditoría cancelada por solicitud del cliente."
            record.status_info.updated_at = utc_now()
            raise
        except Exception as exc:
            record.status_info.status = ScanJobState.FAILED
            record.status_info.error = str(exc)
            record.status_info.updated_at = utc_now()
        finally:
            self._tasks.pop(scan_id, None)

    def get_status(self, scan_id: str) -> ScanStatusResponse:
        """Obtiene el estado en vivo de un escaneo."""
        record = self._jobs.get(scan_id)
        if record is None:
            raise ScanNotFoundError(f"No existe ningún escaneo con id '{scan_id}'.")
        return record.status_info

    def get_report(self, scan_id: str) -> ScanSummary:
        """Retorna el reporte completo cuando el escaneo ha finalizado."""
        record = self._jobs.get(scan_id)
        if record is None:
            raise ScanNotFoundError(f"No existe ningún escaneo con id '{scan_id}'.")
        if record.status_info.status != ScanJobState.COMPLETED or record.summary is None:
            raise ScanNotReadyError(
                f"El escaneo '{scan_id}' está en estado '{record.status_info.status.value}'."
            )
        return record.summary

    async def cancel_scan(self, scan_id: str) -> ScanStatusResponse:
        """Solicita cancelación inmediata de una auditoría activa."""
        record = self._jobs.get(scan_id)
        if record is None:
            raise ScanNotFoundError(f"No existe ningún escaneo con id '{scan_id}'.")

        task = self._tasks.get(scan_id)
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

        return record.status_info

    def active_scan_count(self) -> int:
        """Retorna la cantidad de tareas en ejecución o pendientes."""
        return sum(1 for task in self._tasks.values() if not task.done())

    async def shutdown(self) -> None:
        """Cancela limpiamente todas las auditorías activas al detener el servidor."""
        active = [t for t in self._tasks.values() if not t.done()]
        for task in active:
            task.cancel()
        if active:
            await asyncio.gather(*active, return_exceptions=True)
