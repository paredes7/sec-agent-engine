"""Adaptador hexagonal para modelos locales servidos con Ollama."""

from typing import List, Optional

import httpx

from app.agent.exceptions import AgentLLMError
from app.agent.llm.json_parser import parse_agent_decision_json
from app.models import AgentDecision, ReActStep


class OllamaLLMAdapter:
    """Consulta la API local /api/chat de Ollama en formato JSON estricto."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "llama3.1",
        timeout_seconds: float = 30.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout = timeout_seconds
        self._transport = transport

    async def decide_next_action(
        self,
        system_prompt: str,
        user_prompt: str,
        history: List[ReActStep],
    ) -> AgentDecision:
        """Envía el turno ReAct al servidor local de Ollama."""
        payload = {
            "model": self._model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout, transport=self._transport
            ) as client:
                response = await client.post(f"{self._base_url}/api/chat", json=payload)
                response.raise_for_status()
                data = response.json()
        except Exception as exc:
            raise AgentLLMError(f"Error conectando con Ollama en '{self._base_url}': {exc}") from exc

        message_content = str(data.get("message", {}).get("content", ""))
        return parse_agent_decision_json(message_content)
