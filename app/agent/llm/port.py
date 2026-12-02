"""Puerto hexagonal (Protocol) para proveedores de razonamiento LLM."""

from typing import List, Protocol

from app.models import AgentDecision, ReActStep


class LLMPort(Protocol):
    """Interfaz agnóstica al modelo fundacional consumida por el orquestador ReAct."""

    async def decide_next_action(
        self,
        system_prompt: str,
        user_prompt: str,
        history: List[ReActStep],
    ) -> AgentDecision:
        """Evalúa el contexto actual y retorna la siguiente decisión estructurada."""
        ...
