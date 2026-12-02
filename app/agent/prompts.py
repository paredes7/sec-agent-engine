"""Plantillas de prompts y construcción de contexto para el ciclo ReAct."""

import json
from typing import List

from app.agent.session_memory import SessionMemory
from app.agent.tools import TOOL_DEFINITIONS
from app.models import BaselineMetrics, EndpointDefinition, ParameterDefinition, ReActStep

REACT_SYSTEM_PROMPT = """Eres el cerebro cognitivo de sec-agent-engine, un agente ético de auditoría de seguridad web (OWASP SQLi CWE-89 y XSS CWE-79).

REGLAS ESTRICTAS:
1. Nunca inventes vulnerabilidades ni ejecutes payloads destructivos (DROP, DELETE, UPDATE, INSERT, exfiltración externa).
2. Usa únicamente las herramientas deterministas disponibles.
3. Aprovecha la Memoria de Sesión: si ya se conoce el SGBD o hay WAF activo, prioriza herramientas y dialectos adecuados.
4. Si una herramienta confirma vulnerabilidad, llama inmediatamente a 'finish_parameter_audit' con done=true.
5. Responde SIEMPRE en JSON estricto con exactamente las claves:
   {"thought": "<razonamiento breve>", "tool_name": "<nombre>", "tool_args": {...}, "done": false}
"""


def build_parameter_prompt(
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    baseline: BaselineMetrics,
    memory: SessionMemory,
    history: List[ReActStep],
) -> str:
    """Construye el prompt contextual por turno con metadatos, baseline, memoria e historial."""
    tools_compact = json.dumps(TOOL_DEFINITIONS, ensure_ascii=False)
    history_lines = [
        f"- Paso {s.step_number}: {s.tool_name}({s.tool_args}) => {s.observation}"
        for s in history
    ]
    history_block = "\n".join(history_lines) if history_lines else "Ninguna acción ejecutada aún."

    return (
        f"CONTEXTO DEL ENDPOINT:\n"
        f"- Operación: {endpoint.operation_key}\n"
        f"- Resumen: {endpoint.summary or 'Sin resumen'}\n"
        f"- Stored XSS Sinks: {endpoint.stored_sink_targets or 'Ninguno'}\n\n"
        f"PARÁMETRO OBJETIVO:\n"
        f"- Nombre: {param.name} | Ubicación: {param.location.value} | Tipo: {param.data_type}\n"
        f"- Descripción: {param.description or 'Sin descripción'}\n\n"
        f"LÍNEA BASE (Módulo 2):\n"
        f"- Status HTTP: {baseline.status_code} | Latencia media: {baseline.mean_latency_ms}ms\n"
        f"- Content-Type: {baseline.content_type or 'N/A'} | CSP: {baseline.csp_header or 'Ausente'}\n\n"
        f"MEMORIA DE SESIÓN:\n"
        f"- {memory.to_prompt_context()}\n\n"
        f"HERRAMIENTAS DISPONIBLES:\n{tools_compact}\n\n"
        f"HISTORIAL EN ESTE PARÁMETRO:\n{history_block}\n\n"
        f"Decide el siguiente paso en JSON estricto."
    )
