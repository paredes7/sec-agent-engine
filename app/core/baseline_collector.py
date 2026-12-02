"""Calibrador de Línea Base (Baseline) y generador de entradas benignas."""

import statistics
from collections import Counter
from typing import Any, Dict, List, Optional

from app.core.body_normalizer import compute_body_hash, normalize_response_body
from app.core.exceptions import RequestBuildError
from app.core.http_client import AsyncSecurityHttpClient, HttpExecutionResult
from app.models import (
    ApiContextSpec,
    BaselineMetrics,
    EndpointDefinition,
    ParameterDefinition,
    WafStatus,
)

_FORMAT_DEFAULTS: Dict[str, Any] = {
    "email": "audit@example.com",
    "uuid": "00000000-0000-4000-8000-000000000001",
    "date-time": "2026-01-01T00:00:00Z",
    "date": "2026-01-01",
    "uri": "https://example.com",
    "url": "https://example.com",
}

_TYPE_DEFAULTS: Dict[str, Any] = {
    "integer": 1,
    "number": 1.0,
    "boolean": True,
    "array": [],
    "object": {},
    "string": "test",
}


def generate_benign_value(param: ParameterDefinition) -> Any:
    """Genera un valor legítimo determinista coherente con el esquema del parámetro."""
    if param.example is not None:
        return param.example
    if param.default_value is not None:
        return param.default_value
    if param.enum_values:
        return param.enum_values[0]

    if param.data_format:
        fmt_val = _FORMAT_DEFAULTS.get(param.data_format.lower())
        if fmt_val is not None:
            return fmt_val

    return _TYPE_DEFAULTS.get(param.data_type.lower(), "test")


def build_benign_param_values(
    endpoint: EndpointDefinition,
    overrides: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construye el mapa completo de valores benignos para calibrar un endpoint."""
    values = {param.name: generate_benign_value(param) for param in endpoint.parameters}
    if overrides:
        values.update(overrides)
    return values


def _merge_waf_statuses(statuses: List[WafStatus]) -> WafStatus:
    """Consolida los estados WAF observados durante las rondas de calibración."""
    detected = any(s.detected for s in statuses)
    rate_limited = any(s.rate_limited for s in statuses)
    vendor = next((s.vendor for s in statuses if s.vendor), None)
    max_delay = max((s.recommended_delay_seconds for s in statuses), default=0.0)

    unique_evidence: List[str] = []
    for status in statuses:
        for item in status.evidence:
            if item not in unique_evidence:
                unique_evidence.append(item)

    return WafStatus(
        detected=detected,
        vendor=vendor,
        rate_limited=rate_limited,
        recommended_delay_seconds=max_delay,
        evidence=unique_evidence,
    )


class BaselineCollector:
    """Captura métricas estadísticas en reposo antes de ejecutar pruebas ofensivas."""

    def __init__(self, http_client: AsyncSecurityHttpClient) -> None:
        self._client = http_client

    async def collect_endpoint_baseline(
        self,
        endpoint: EndpointDefinition,
        base_url: str,
        samples: int = 3,
        param_overrides: Optional[Dict[str, Any]] = None,
    ) -> BaselineMetrics:
        """Envía N peticiones benignas al endpoint y calcula su BaselineMetrics."""
        sample_total = max(1, samples)
        benign_values = build_benign_param_values(endpoint, overrides=param_overrides)

        results: List[HttpExecutionResult] = []
        for _ in range(sample_total):
            result = await self._client.send_endpoint(
                endpoint=endpoint,
                base_url=base_url,
                param_values=benign_values,
            )
            results.append(result)

        snapshots = [r.snapshot for r in results]
        latencies = [s.latency_ms for s in snapshots]
        dominant_status = Counter(s.status_code for s in snapshots).most_common(1)[0][0]
        representative = next(
            (s for s in reversed(snapshots) if s.status_code == dominant_status),
            snapshots[-1],
        )

        mean_latency = round(statistics.mean(latencies), 3)
        std_latency = round(statistics.stdev(latencies), 3) if len(latencies) >= 2 else 0.0

        normalized = normalize_response_body(representative.body_text)
        body_hash = compute_body_hash(normalized)

        return BaselineMetrics(
            operation_key=endpoint.operation_key,
            endpoint_path=endpoint.path,
            http_method=endpoint.method,
            sample_count=len(snapshots),
            status_code=dominant_status,
            mean_latency_ms=mean_latency,
            std_latency_ms=std_latency,
            body_length=representative.body_length,
            content_type=representative.content_type,
            headers=representative.headers,
            normalized_body=normalized,
            body_hash=body_hash,
            waf_status=_merge_waf_statuses([r.waf_status for r in results]),
        )

    async def collect_api_baselines(
        self,
        spec: ApiContextSpec,
        base_url_override: Optional[str] = None,
        samples: int = 3,
    ) -> Dict[str, BaselineMetrics]:
        """Calibra la línea base para todos los endpoints de un ApiContextSpec."""
        target_base_url = (base_url_override or spec.base_url or "").strip()
        if not target_base_url:
            raise RequestBuildError(
                "No se definió 'base_url' en el contrato ni como parámetro explícito."
            )

        baselines: Dict[str, BaselineMetrics] = {}
        for endpoint in spec.endpoints:
            baselines[endpoint.operation_key] = await self.collect_endpoint_baseline(
                endpoint=endpoint,
                base_url=target_base_url,
                samples=samples,
            )
        return baselines
