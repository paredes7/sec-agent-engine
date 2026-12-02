"""Pruebas unitarias para los modelos del Módulo 2 en app/models/baseline/."""

import pytest

from app.models import BaselineMetrics, HttpMethod, HttpResponseSnapshot, WafStatus

pytestmark = pytest.mark.unit


def test_http_response_snapshot_normalizes_headers_and_content_flags() -> None:
    """Normaliza cabeceras a minúsculas y deriva longitud, JSON y HTML."""
    snap = HttpResponseSnapshot(
        url="http://localhost:3000/api/items",
        method="get",
        status_code=200,
        latency_ms=18.4,
        headers={"Content-Type": "application/json; charset=utf-8", "X-Custom": "Val"},
        body_text='{"items": []}',
    )

    assert snap.method == HttpMethod.GET
    assert snap.body_length == 13
    assert snap.is_json is True
    assert snap.is_html is False
    assert snap.header_value("x-custom") == "Val"


def test_baseline_metrics_derives_security_and_natural_failure_flags() -> None:
    """Deriva is_naturally_failing, csp_header y nosniff_enabled automáticamente."""
    metrics = BaselineMetrics(
        operation_key="GET /api/broken",
        endpoint_path="/api/broken",
        http_method=HttpMethod.GET,
        status_code=500,
        mean_latency_ms=42.0,
        body_length=25,
        headers={
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
        },
        body_hash="deadbeef",
        waf_status=WafStatus(detected=False),
    )

    assert metrics.is_naturally_failing is True
    assert metrics.csp_header == "default-src 'self'"
    assert metrics.nosniff_enabled is True
