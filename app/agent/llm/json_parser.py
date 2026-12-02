"""Utilidad compartida para parsear respuestas JSON de modelos LLM a AgentDecision."""

import json
import re

from pydantic import ValidationError

from app.agent.exceptions import AgentLLMError
from app.models import AgentDecision

_CODE_FENCE_RE = re.compile(r"(?:^```(?:json)?\s*)|(?:\s*```$)", re.IGNORECASE)


def parse_agent_decision_json(raw_text: str) -> AgentDecision:
    """Limpia bloques Markdown opcionales y valida la salida JSON contra AgentDecision."""
    cleaned = _CODE_FENCE_RE.sub("", (raw_text or "").strip()).strip()
    if not cleaned:
        raise AgentLLMError("El proveedor LLM devolvió una respuesta vacía.")

    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise AgentLLMError(f"La respuesta del LLM no es JSON válido: {exc}") from exc

    try:
        return AgentDecision.model_validate(payload)
    except ValidationError as exc:
        raise AgentLLMError(f"El JSON del LLM no cumple el esquema AgentDecision: {exc}") from exc
