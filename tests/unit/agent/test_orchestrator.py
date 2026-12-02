"""Pruebas unitarias integrales para app/agent/orchestrator.py (Ciclo ReAct)."""

import json
from typing import Dict, List, Optional

import httpx
import pytest

from app.agent import AgentModuleError, HeuristicLLMAdapter, SecurityAgentOrchestrator
from app.core import AsyncSecurityHttpClient
from app.models import (
    AgentDecision,
    ApiContextSpec,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    ReActStep,
    SourceFormat,
)
from app.verifiers.xss import DomExecutionResult

pytestmark = pytest.mark.unit


class _FakeDomRunner:
    """Simula confirmación V8 positiva en Playwright para Stored XSS."""

    async def verify_url(
        self, url: str, token: str, headers: Optional[Dict[str, str]] = None
    ) -> DomExecutionResult:
        return DomExecutionResult(executed=True, evidence=f"JS dialog ejecutado: {token}")


class _AdaptiveFakeLLM:
    """Simula un LLM que usa send_custom_sqli_probe adaptativo ante bloqueo."""

    async def decide_next_action(
        self, system_prompt: str, user_prompt: str, history: List[ReActStep]
    ) -> AgentDecision:
        if any(step.vulnerable_found for step in history):
            return AgentDecision(
                thought="Vulnerabilidad confirmada con sonda adaptativa.",
                tool_name="finish_parameter_audit",
                tool_args={"reason": "Confirmado"},
                done=True,
            )
        if not history:
            return AgentDecision(
                thought="Probar sonda estándar inicial.",
                tool_name="send_custom_sqli_probe",
                tool_args={"payload": "UNION SELECT 1"},
                done=False,
            )
        if "WAF" in history[-1].observation:
            return AgentDecision(
                thought="El WAF bloqueó UNION SELECT; mutar con comentario inline.",
                tool_name="send_custom_sqli_probe",
                tool_args={"payload": "UN/**/ION'"},
                done=False,
            )
        return AgentDecision(
            thought="Finalizar prueba.",
            tool_name="finish_parameter_audit",
            tool_args={"reason": "Sin más vectores"},
            done=True,
        )


async def test_orchestrator_runs_autonomous_scan_on_sample_openapi(
    openapi_spec: ApiContextSpec,
) -> None:
    """Audita sample_openapi.yaml detectando SQLi (PostgreSQL) y Stored XSS automáticamente."""
    stored_comments: list[str] = []
    progress_events: list[tuple[str, int, int]] = []

    def vulnerable_app(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/products/search":
            q = request.url.params.get("q", "")
            if "'" in q:
                return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")
            return httpx.Response(200, json={"items": ["laptop"]})
        if request.url.path == "/api/comments" and request.method == "POST":
            stored_comments.append(json.loads(request.content).get("content", ""))
            return httpx.Response(201, json={"saved": True})
        if request.url.path == "/api/comments" and request.method == "GET":
            return httpx.Response(
                200, headers={"Content-Type": "text/html"}, text="<div>" + "".join(stored_comments) + "</div>"
            )
        return httpx.Response(200, json={"ok": True})

    llm = HeuristicLLMAdapter(include_time_based=False)
    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(vulnerable_app)) as client:
        orchestrator = SecurityAgentOrchestrator(
            client=client,
            llm=llm,
            dom_runner=_FakeDomRunner(),
            max_steps_per_param=5,
            baseline_samples=1,
        )
        summary = await orchestrator.run_scan(
            spec=openapi_spec,
            scan_id="scan-e2e-agent",
            progress_callback=lambda op, idx, total: progress_events.append((op, idx, total)),
        )

    assert summary.scan_id == "scan-e2e-agent"
    assert summary.endpoints_analyzed == len(openapi_spec.endpoints)
    assert len(progress_events) == len(openapi_spec.endpoints)
    assert summary.detected_dbms == "PostgreSQL"
    assert summary.total_probes_sent > 0
    assert len(summary.reasoning_trace) > 0

    cwes = {f.cwe_id for f in summary.findings}
    assert cwes == {"CWE-89", "CWE-79"}


async def test_orchestrator_adapts_payload_when_waf_blocks() -> None:
    """Verifica el bucle ReAct adaptativo mutando payload tras bloqueo WAF."""
    spec = ApiContextSpec(
        base_url="http://app.local",
        source_format=SourceFormat.OPENAPI,
        endpoints=[
            EndpointDefinition(
                path="/api/filter",
                method=HttpMethod.GET,
                parameters=[ParameterDefinition(name="sort", location=ParameterLocation.QUERY)],
            )
        ],
    )

    def waf_app(request: httpx.Request) -> httpx.Response:
        sort_val = request.url.params.get("sort", "")
        if "UNION SELECT" in sort_val:
            return httpx.Response(403, text="This error was generated by mod_security")
        if "UN/**/ION'" in sort_val:
            return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")
        return httpx.Response(200, json={"ok": True})

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(waf_app)) as client:
        orchestrator = SecurityAgentOrchestrator(
            client=client, llm=_AdaptiveFakeLLM(), baseline_samples=1
        )
        summary = await orchestrator.run_scan(spec)

    assert summary.waf_detected is True
    assert summary.waf_vendor == "ModSecurity"
    assert summary.detected_dbms == "PostgreSQL"
    assert len(summary.findings) == 1
    assert summary.findings[0].evidence.payload == "UN/**/ION'"


async def test_orchestrator_requires_base_url() -> None:
    """Lanza AgentModuleError si no existe base_url en el contrato ni override."""
    spec = ApiContextSpec(source_format=SourceFormat.OPENAPI, endpoints=[])
    async with AsyncSecurityHttpClient() as client:
        orchestrator = SecurityAgentOrchestrator(client=client, llm=HeuristicLLMAdapter())
        with pytest.raises(AgentModuleError, match="base_url"):
            await orchestrator.run_scan(spec)
