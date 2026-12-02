"""Manejador de herramienta XSS para el registro del Agente ReAct."""

from typing import Dict, Optional

from app.agent.session_memory import SessionMemory
from app.agent.tools.schemas import ToolExecutionResult
from app.models import BaselineMetrics, EndpointDefinition, ParameterDefinition
from app.verifiers import CrossSiteScriptingVerifier


async def handle_xss_contextual(
    verifier: CrossSiteScriptingVerifier,
    memory: SessionMemory,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    sink_endpoints: Optional[Dict[str, EndpointDefinition]],
) -> ToolExecutionResult:
    """Ejecuta verificación contextual de Reflected/Stored XSS y actualiza memoria."""
    outcome = await verifier.verify_parameter(
        endpoint, param, base_url, baseline, sink_endpoints=sink_endpoints
    )
    memory.increment_probes(outcome.probes_sent)
    if outcome.waf_blocked:
        memory.record_waf()
    if outcome.vulnerable and outcome.finding is not None:
        memory.add_finding(outcome.finding)
        return ToolExecutionResult(
            observation=f"VULNERABLE ({outcome.finding.vulnerability_type.value}): {outcome.notes}",
            vulnerable_found=True,
            probes_sent=outcome.probes_sent,
        )
    return ToolExecutionResult(
        observation=f"No vulnerable a XSS: {outcome.notes}",
        probes_sent=outcome.probes_sent,
    )
