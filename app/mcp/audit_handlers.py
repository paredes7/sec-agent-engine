"""Manejadores MCP para verificación SQLi/XSS (Módulo 3) y auditoría ReAct (Módulo 4)."""

from typing import Any, Dict, Optional

import httpx

from app.agent import HeuristicLLMAdapter, LLMPort, SecurityAgentOrchestrator, create_llm_adapter
from app.config import get_settings
from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import (
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    SourceFormat,
)
from app.parsers import load_api_context_from_text
from app.verifiers import (
    CrossSiteScriptingVerifier,
    PlaywrightDomRunner,
    SQLInjectionVerifier,
)
from app.verifiers.xss import DomExecutionPort


def _build_single_param_endpoint(
    path: str,
    method: str,
    param_name: str,
    param_location: str,
    param_type: str,
) -> tuple[EndpointDefinition, ParameterDefinition]:
    """Construye un EndpointDefinition y su ParameterDefinition objetivo."""
    param = ParameterDefinition(
        name=param_name,
        location=ParameterLocation(param_location.strip().lower()),
        data_type=param_type.strip().lower(),
        required=True,
    )
    endpoint = EndpointDefinition(
        path=path,
        method=HttpMethod(method.strip().upper()),
        parameters=[param],
    )
    return endpoint, param


async def verify_sqli_parameter_handler(
    base_url: str,
    path: str,
    method: str,
    param_name: str,
    param_location: str = "query",
    param_type: str = "string",
    enable_time_based: bool = False,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """Calibra línea base y ejecuta verificación SQLi (Error, Boolean, Time) bajo guardrails."""
    endpoint, param = _build_single_param_endpoint(
        path, method, param_name, param_location, param_type
    )
    async with AsyncSecurityHttpClient(transport=transport) as client:
        baseline = await BaselineCollector(client).collect_endpoint_baseline(
            endpoint=endpoint, base_url=base_url, samples=2
        )
        outcome = await SQLInjectionVerifier(
            client, enable_time_based=enable_time_based
        ).verify_parameter(endpoint, param, base_url, baseline)
    return outcome.model_dump(mode="json")


async def verify_xss_parameter_handler(
    base_url: str,
    path: str,
    method: str,
    param_name: str,
    param_location: str = "query",
    param_type: str = "string",
    use_playwright: bool = False,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    dom_runner: Optional[DomExecutionPort] = None,
) -> Dict[str, Any]:
    """Calibra línea base y ejecuta verificación contextual XSS (opcionalmente con Playwright)."""
    endpoint, param = _build_single_param_endpoint(
        path, method, param_name, param_location, param_type
    )
    resolved_dom = dom_runner or (PlaywrightDomRunner() if use_playwright else None)
    async with AsyncSecurityHttpClient(transport=transport) as client:
        baseline = await BaselineCollector(client).collect_endpoint_baseline(
            endpoint=endpoint, base_url=base_url, samples=1
        )
        outcome = await CrossSiteScriptingVerifier(
            client, dom_runner=resolved_dom
        ).verify_parameter(endpoint, param, base_url, baseline)
    return outcome.model_dump(mode="json")


async def run_context_guided_audit_handler(
    content: str,
    source_format: str = "openapi",
    base_url_override: str = "",
    use_heuristic: bool = True,
    transport: Optional[httpx.AsyncBaseTransport] = None,
    llm_override: Optional[LLMPort] = None,
) -> Dict[str, Any]:
    """Ejecuta una auditoría completa guiada por contexto (Módulos 1, 2, 3 y 4)."""
    fmt = SourceFormat(source_format.strip().lower())
    spec = load_api_context_from_text(content, fmt)

    if llm_override is not None:
        llm: LLMPort = llm_override
    elif use_heuristic:
        llm = HeuristicLLMAdapter(include_time_based=False)
    else:
        llm = create_llm_adapter(get_settings())

    async with AsyncSecurityHttpClient(transport=transport) as client:
        orchestrator = SecurityAgentOrchestrator(
            client=client,
            llm=llm,
            baseline_samples=1,
        )
        summary = await orchestrator.run_scan(
            spec=spec,
            base_url_override=base_url_override or None,
        )
    return summary.model_dump(mode="json")
