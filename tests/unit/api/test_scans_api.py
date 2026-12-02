"""Pruebas unitarias e integración en memoria para la API REST FastAPI (Módulo 5)."""

import asyncio
import json
from pathlib import Path
from typing import Dict, Optional

import httpx
import pytest

from app.api import ScanJobManager
from app.config import Settings
from app.main import create_app
from app.models import ScanJobState
from app.verifiers.xss import DomExecutionResult

pytestmark = pytest.mark.unit


class _FakeDomRunner:
    async def verify_url(
        self, url: str, token: str, headers: Optional[Dict[str, str]] = None
    ) -> DomExecutionResult:
        return DomExecutionResult(executed=True, evidence=f"JS dialog ejecutado: {token}")


def _build_vulnerable_transport() -> httpx.MockTransport:
    stored_comments: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/products/search":
            q = request.url.params.get("q", "")
            if "'" in q:
                return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")
            return httpx.Response(200, json={"items": ["Laptop"]})
        if request.url.path == "/api/comments" and request.method == "POST":
            stored_comments.append(json.loads(request.content).get("content", ""))
            return httpx.Response(201, json={"saved": True})
        if request.url.path == "/api/comments" and request.method == "GET":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text="<div>" + "".join(stored_comments) + "</div>",
            )
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handler)


async def test_health_endpoint_returns_service_metadata() -> None:
    """Valida GET /health con configuración y contador de escaneos activos."""
    settings = Settings(llm_provider="heuristic", llm_model="heuristic-v1")
    app = create_app(settings=settings, job_manager=ScanJobManager(settings=settings))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.get("/health")

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "sec-agent-engine"
    assert data["llm_provider"] == "heuristic"
    assert data["active_scans"] == 0


async def test_full_scan_lifecycle_via_rest_endpoints(sample_openapi_path: Path) -> None:
    """Ejecuta POST /scans -> GET /status -> GET /report detectando SQLi y Stored XSS."""
    settings = Settings(llm_provider="heuristic")
    manager = ScanJobManager(
        settings=settings,
        transport=_build_vulnerable_transport(),
        dom_runner=_FakeDomRunner(),
    )
    app = create_app(settings=settings, job_manager=manager)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        create_resp = await client.post(
            "/api/v1/scans",
            json={
                "spec_content": sample_openapi_path.read_text(encoding="utf-8"),
                "source_format": "openapi",
                "use_heuristic": True,
                "baseline_samples": 1,
            },
        )
        assert create_resp.status_code == 202
        scan_id = create_resp.json()["scan_id"]

        # Espera a que termine la tarea en segundo plano
        final_status = None
        for _ in range(80):
            st_resp = await client.get(f"/api/v1/scans/{scan_id}/status")
            assert st_resp.status_code == 200
            final_status = st_resp.json()
            if final_status["status"] == ScanJobState.COMPLETED.value:
                break
            await asyncio.sleep(0.02)

        assert final_status is not None
        assert final_status["status"] == "COMPLETED"
        assert final_status["progress_percentage"] == 100
        assert final_status["findings_count"] == 2

        rep_resp = await client.get(f"/api/v1/scans/{scan_id}/report")
        assert rep_resp.status_code == 200
        report = rep_resp.json()
        assert report["detected_dbms"] == "PostgreSQL"
        assert {f["cwe_id"] for f in report["findings"]} == {"CWE-89", "CWE-79"}

    await manager.shutdown()


async def test_upload_endpoint_and_error_status_codes(sample_markdown_path: Path) -> None:
    """Valida subida multipart .md, 404, 409 conflict, 422 y cancelación."""
    settings = Settings(llm_provider="heuristic")

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.2)
        return httpx.Response(200, json={"ok": True})

    manager = ScanJobManager(
        settings=settings,
        transport=httpx.MockTransport(slow_handler),
    )
    app = create_app(settings=settings, job_manager=manager)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 404 para scan inexistente
        assert (await client.get("/api/v1/scans/unknown-id/status")).status_code == 404

        # 422 para contrato inválido
        bad_resp = await client.post(
            "/api/v1/scans",
            json={"spec_content": "not: valid_openapi", "source_format": "openapi", "use_heuristic": True},
        )
        assert bad_resp.status_code == 422

        # Upload Markdown multipart
        upload_resp = await client.post(
            "/api/v1/scans/upload",
            files={"file": ("sample_endpoints.md", sample_markdown_path.read_bytes(), "text/markdown")},
            data={"use_heuristic": "true"},
        )
        assert upload_resp.status_code == 202
        scan_id = upload_resp.json()["scan_id"]

        # 409 Conflict si el reporte se pide antes de finalizar
        conflict_resp = await client.get(f"/api/v1/scans/{scan_id}/report")
        assert conflict_resp.status_code == 409

        # Cancelación limpia
        cancel_resp = await client.post(f"/api/v1/scans/{scan_id}/cancel")
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["status"] == "CANCELLED"

    await manager.shutdown()
