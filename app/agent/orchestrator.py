"""Orquestador principal del Agente IA (Ciclo ReAct) para auditorías autónomas."""

from typing import Callable, Dict, List, Optional
from uuid import uuid4

from app.agent.exceptions import AgentModuleError
from app.agent.llm import LLMPort
from app.agent.prompts import REACT_SYSTEM_PROMPT, build_parameter_prompt
from app.agent.session_memory import SessionMemory
from app.agent.tools import SecurityToolRegistry
from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import (
    ApiContextSpec,
    BaselineMetrics,
    EndpointDefinition,
    ParameterDefinition,
    ReActStep,
    ScanSummary,
)
from app.verifiers.xss import DomExecutionPort

ProgressCallback = Callable[[str, int, int], None]


def _prioritize_parameters(parameters: List[ParameterDefinition]) -> List[ParameterDefinition]:
    """Ordena parámetros dando prioridad a obligatorios y campos de texto."""
    return sorted(
        parameters,
        key=lambda p: (not p.required, p.data_type != "string"),
    )


class SecurityAgentOrchestrator:
    """Coordina Módulos 1, 2, 3 y 4 ejecutando auditorías guiadas por contexto."""

    def __init__(
        self,
        client: AsyncSecurityHttpClient,
        llm: LLMPort,
        dom_runner: Optional[DomExecutionPort] = None,
        max_steps_per_param: int = 5,
        baseline_samples: int = 3,
        sleep_seconds: float = 4.0,
        tolerance_seconds: float = 0.5,
    ) -> None:
        self._client = client
        self._llm = llm
        self._dom_runner = dom_runner
        self._max_steps_per_param = max(1, max_steps_per_param)
        self._baseline_samples = max(1, baseline_samples)
        self._sleep_seconds = sleep_seconds
        self._tolerance_seconds = tolerance_seconds

    async def run_scan(
        self,
        spec: ApiContextSpec,
        base_url_override: Optional[str] = None,
        scan_id: Optional[str] = None,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanSummary:
        """Ejecuta calibración de línea base y el ciclo ReAct sobre toda la API."""
        target_url = (base_url_override or spec.base_url or "").strip().rstrip("/")
        if not target_url:
            raise AgentModuleError(
                "Se requiere una 'base_url' en el contrato o como parámetro explícito."
            )

        resolved_scan_id = scan_id or uuid4().hex
        memory = SessionMemory(resolved_scan_id)
        registry = SecurityToolRegistry(
            client=self._client,
            memory=memory,
            dom_runner=self._dom_runner,
            sleep_seconds=self._sleep_seconds,
            tolerance_seconds=self._tolerance_seconds,
        )

        baselines = await BaselineCollector(self._client).collect_api_baselines(
            spec=spec,
            base_url_override=target_url,
            samples=self._baseline_samples,
        )
        for baseline in baselines.values():
            if baseline.waf_status.detected:
                memory.record_waf(baseline.waf_status.vendor)

        endpoints_by_key: Dict[str, EndpointDefinition] = {
            ep.operation_key: ep for ep in spec.endpoints
        }
        total_endpoints = len(spec.endpoints)

        for idx, endpoint in enumerate(spec.endpoints, start=1):
            if progress_callback is not None:
                progress_callback(endpoint.operation_key, idx, total_endpoints)

            baseline = baselines[endpoint.operation_key]
            for param in _prioritize_parameters(endpoint.parameters):
                memory.parameters_tested += 1
                await self._audit_parameter(
                    endpoint=endpoint,
                    param=param,
                    base_url=target_url,
                    baseline=baseline,
                    memory=memory,
                    registry=registry,
                    sink_endpoints=endpoints_by_key,
                )

        return ScanSummary(
            scan_id=resolved_scan_id,
            target_url=target_url,
            api_title=spec.title,
            endpoints_analyzed=total_endpoints,
            parameters_tested=memory.parameters_tested,
            total_probes_sent=memory.total_probes_sent,
            detected_dbms=memory.detected_dbms,
            waf_detected=memory.waf_active,
            waf_vendor=memory.waf_vendor,
            findings=memory.findings,
            reasoning_trace=memory.reasoning_trace,
        )

    async def _audit_parameter(
        self,
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        base_url: str,
        baseline: BaselineMetrics,
        memory: SessionMemory,
        registry: SecurityToolRegistry,
        sink_endpoints: Dict[str, EndpointDefinition],
    ) -> None:
        """Ejecuta el bucle Pensamiento -> Acción -> Observación sobre un parámetro."""
        param_history: List[ReActStep] = []

        for step_num in range(1, self._max_steps_per_param + 1):
            user_prompt = build_parameter_prompt(
                endpoint=endpoint,
                param=param,
                baseline=baseline,
                memory=memory,
                history=param_history,
            )
            decision = await self._llm.decide_next_action(
                system_prompt=REACT_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                history=param_history,
            )
            tool_result = await registry.execute(
                tool_name=decision.tool_name,
                tool_args=decision.tool_args,
                endpoint=endpoint,
                param=param,
                base_url=base_url,
                baseline=baseline,
                sink_endpoints=sink_endpoints,
            )
            step = ReActStep(
                step_number=step_num,
                operation_key=endpoint.operation_key,
                parameter_name=param.name,
                thought=decision.thought,
                tool_name=decision.tool_name,
                tool_args=decision.tool_args,
                observation=tool_result.observation,
                vulnerable_found=tool_result.vulnerable_found,
            )
            param_history.append(step)
            memory.record_step(step)

            if decision.done or tool_result.done:
                break
