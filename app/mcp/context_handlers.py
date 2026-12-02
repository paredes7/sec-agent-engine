"""Manejadores MCP para ingestión de contexto (Módulo 1) y calibración HTTP (Módulo 2)."""

from typing import Any, Dict, List, Optional

import httpx

from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import (
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    SourceFormat,
)
from app.parsers import load_api_context_from_text


async def parse_api_context_handler(
    content: str,
    source_format: str = "openapi",
) -> Dict[str, Any]:
    """Parsea un contrato OpenAPI (YAML/JSON) o tabla Markdown a ApiContextSpec JSON."""
    fmt = SourceFormat(source_format.strip().lower())
    spec = load_api_context_from_text(content, fmt)
    return spec.model_dump(mode="json")


async def collect_endpoint_baseline_handler(
    base_url: str,
    path: str,
    method: str = "GET",
    param_names: Optional[List[str]] = None,
    samples: int = 3,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """Calibra la línea base estadística de un endpoint y detecta presencia de WAF."""
    params = [
        ParameterDefinition(
            name=name,
            location=ParameterLocation.PATH if f"{{{name}}}" in path else ParameterLocation.QUERY,
        )
        for name in (param_names or [])
    ]
    endpoint = EndpointDefinition(
        path=path,
        method=HttpMethod(method.strip().upper()),
        parameters=params,
    )
    async with AsyncSecurityHttpClient(transport=transport) as client:
        baseline = await BaselineCollector(client).collect_endpoint_baseline(
            endpoint=endpoint,
            base_url=base_url,
            samples=samples,
        )
    return baseline.model_dump(mode="json")
