"""Despachador central de herramientas invocables desde el ciclo ReAct."""

from typing import Any, Dict, Optional

from app.agent.session_memory import SessionMemory
from app.agent.tools.schemas import TOOL_DEFINITIONS, ToolExecutionResult
from app.agent.tools.sqli_handlers import (
    handle_custom_sqli_probe,
    handle_sqli_boolean,
    handle_sqli_error,
    handle_sqli_time,
)
from app.agent.tools.xss_handler import handle_xss_contextual
from app.core import AsyncSecurityHttpClient
from app.models import BaselineMetrics, EndpointDefinition, ParameterDefinition
from app.verifiers import CrossSiteScriptingVerifier
from app.verifiers.xss import DomExecutionPort


class SecurityToolRegistry:
    """Enruta llamadas del LLM hacia los handlers deterministas del Módulo 3."""

    def __init__(
        self,
        client: AsyncSecurityHttpClient,
        memory: SessionMemory,
        dom_runner: Optional[DomExecutionPort] = None,
        sleep_seconds: float = 4.0,
        tolerance_seconds: float = 0.5,
    ) -> None:
        self._client = client
        self._memory = memory
        self._xss_verifier = CrossSiteScriptingVerifier(client, dom_runner=dom_runner)
        self._sleep_seconds = sleep_seconds
        self._tolerance_seconds = tolerance_seconds

    async def execute(
        self,
        tool_name: str,
        tool_args: Dict[str, Any],
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        base_url: str,
        baseline: BaselineMetrics,
        sink_endpoints: Optional[Dict[str, EndpointDefinition]] = None,
    ) -> ToolExecutionResult:
        """Ejecuta la herramienta solicitada y retorna una observación textual."""
        if tool_name == "finish_parameter_audit":
            reason = str(tool_args.get("reason", "Auditoría del parámetro concluida."))
            return ToolExecutionResult(observation=reason, done=True)

        if tool_name == "test_sqli_error":
            return await handle_sqli_error(
                self._client, self._memory, endpoint, param, base_url, baseline
            )

        if tool_name == "test_sqli_boolean":
            return await handle_sqli_boolean(
                self._client, self._memory, endpoint, param, base_url, baseline
            )

        if tool_name == "test_sqli_time":
            dbms_arg = tool_args.get("preferred_dbms")
            preferred = str(dbms_arg) if dbms_arg else self._memory.detected_dbms
            return await handle_sqli_time(
                self._client,
                self._memory,
                endpoint,
                param,
                base_url,
                baseline,
                preferred_dbms=preferred,
                sleep_seconds=self._sleep_seconds,
                tolerance_seconds=self._tolerance_seconds,
            )

        if tool_name == "test_xss_contextual":
            return await handle_xss_contextual(
                self._xss_verifier,
                self._memory,
                endpoint,
                param,
                base_url,
                baseline,
                sink_endpoints,
            )

        if tool_name == "send_custom_sqli_probe":
            payload = str(tool_args.get("payload", ""))
            return await handle_custom_sqli_probe(
                self._client, self._memory, endpoint, param, base_url, baseline, payload
            )

        valid_names = ", ".join(t["name"] for t in TOOL_DEFINITIONS)
        return ToolExecutionResult(
            observation=f"Herramienta desconocida '{tool_name}'. Herramientas válidas: {valid_names}."
        )
