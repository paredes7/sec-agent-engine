"""Adaptador hexagonal para Google Gemini API usando el SDK oficial google-genai."""

from typing import List

from app.agent.exceptions import AgentLLMError
from app.agent.llm.json_parser import parse_agent_decision_json
from app.models import AgentDecision, ReActStep


class GeminiLLMAdapter:
    """Ejecuta razonamiento ReAct estructurado contra modelos Google Gemini."""

    def __init__(self, api_key: str, model: str = "gemini-2.5-flash") -> None:
        if not api_key or not api_key.strip():
            raise AgentLLMError("Se requiere 'GEMINI_API_KEY' para inicializar GeminiLLMAdapter.")
        self._api_key = api_key.strip()
        self._model = model

    async def decide_next_action(
        self,
        system_prompt: str,
        user_prompt: str,
        history: List[ReActStep],
    ) -> AgentDecision:
        """Invoca Gemini en modo JSON estructurado sobre AgentDecision."""
        try:
            from google import genai
            from google.genai import types
        except ImportError as exc:
            raise AgentLLMError("La librería 'google-genai' no está instalada.") from exc

        try:
            client = genai.Client(api_key=self._api_key)
            response = await client.aio.models.generate_content(
                model=self._model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    response_schema=AgentDecision,
                    temperature=0.1,
                ),
            )
            return parse_agent_decision_json(response.text or "")
        except AgentLLMError:
            raise
        except Exception as exc:
            raise AgentLLMError(f"Error consultando Gemini API: {exc}") from exc
