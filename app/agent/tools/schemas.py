"""Esquemas JSON de herramientas y modelo de resultado de ejecución para el Agente."""

from dataclasses import dataclass
from typing import Any, Dict, List

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "test_sqli_error",
        "description": "Ejecuta sondas no destructivas de ruptura de sintaxis SQL y analiza errores nativos de SGBD.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "test_sqli_boolean",
        "description": "Ejecuta verificación diferencial booleana (pares TRUE/FALSE normalizados) con doble confirmación.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "test_sqli_time",
        "description": "Ejecuta inyección condicional basada en tiempo con control negativo obligatorio (1=2).",
        "parameters": {
            "type": "object",
            "properties": {
                "preferred_dbms": {
                    "type": "string",
                    "description": "SGBD objetivo si ya se conoce (PostgreSQL, MySQL, MSSQL).",
                }
            },
            "required": [],
        },
    },
    {
        "name": "test_xss_contextual",
        "description": "Analiza reflexión por canario, contexto sintáctico DOM/HTML y verifica Reflected o Stored XSS.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "send_custom_sqli_probe",
        "description": "Envía un payload SQLi adaptativo personalizado (ej. evasión de WAF o cláusula ORDER BY) validado por guardrails.",
        "parameters": {
            "type": "object",
            "properties": {
                "payload": {
                    "type": "string",
                    "description": "Payload no destructivo a probar en el parámetro actual.",
                }
            },
            "required": ["payload"],
        },
    },
    {
        "name": "finish_parameter_audit",
        "description": "Finaliza la auditoría del parámetro actual indicando la conclusión resumida.",
        "parameters": {
            "type": "object",
            "properties": {
                "reason": {
                    "type": "string",
                    "description": "Conclusión breve de por qué se finaliza.",
                }
            },
            "required": ["reason"],
        },
    },
]


@dataclass(slots=True)
class ToolExecutionResult:
    """Resultado normalizado de invocar una herramienta desde el ciclo ReAct."""

    observation: str
    vulnerable_found: bool = False
    done: bool = False
    probes_sent: int = 0
