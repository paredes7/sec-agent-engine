"""Adaptador heurístico determinista para ejecución sin API Key externa."""

from typing import List

from app.models import AgentDecision, ReActStep


class HeuristicLLMAdapter:
    """Planificador determinista de respaldo que emula el ciclo ReAct paso a paso."""

    def __init__(self, include_time_based: bool = True) -> None:
        self._sequence = ["test_sqli_error", "test_sqli_boolean", "test_xss_contextual"]
        if include_time_based:
            self._sequence.append("test_sqli_time")

    async def decide_next_action(
        self,
        system_prompt: str,
        user_prompt: str,
        history: List[ReActStep],
    ) -> AgentDecision:
        """Selecciona la siguiente herramienta no ejecutada o concluye si halló falla."""
        if any(step.vulnerable_found for step in history):
            return AgentDecision(
                thought="Se confirmó una vulnerabilidad en el paso previo; concluyendo auditoría del parámetro.",
                tool_name="finish_parameter_audit",
                tool_args={"reason": "Vulnerabilidad confirmada."},
                done=True,
            )

        is_numeric = "Tipo: integer" in user_prompt or "Tipo: number" in user_prompt or "Tipo: boolean" in user_prompt
        executed_tools = {step.tool_name for step in history}

        for tool in self._sequence:
            if tool == "test_xss_contextual" and is_numeric:
                continue
            if tool not in executed_tools:
                return AgentDecision(
                    thought=f"Ejecutar verificación determinista '{tool}' según el contexto del parámetro.",
                    tool_name=tool,
                    tool_args={},
                    done=False,
                )

        return AgentDecision(
            thought="Todas las verificaciones planificadas concluyeron sin hallazgos.",
            tool_name="finish_parameter_audit",
            tool_args={"reason": "Pruebas completadas sin indicios."},
            done=True,
        )
