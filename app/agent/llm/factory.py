"""Fábrica para instanciar el adaptador LLM configurado en Settings."""

from app.agent.llm.gemini_adapter import GeminiLLMAdapter
from app.agent.llm.heuristic_adapter import HeuristicLLMAdapter
from app.agent.llm.ollama_adapter import OllamaLLMAdapter
from app.agent.llm.port import LLMPort
from app.config import Settings


def create_llm_adapter(settings: Settings) -> LLMPort:
    """Construye el adaptador LLM correspondiente a la configuración activa."""
    if settings.llm_provider == "gemini":
        return GeminiLLMAdapter(
            api_key=settings.gemini_api_key or "",
            model=settings.llm_model,
        )
    if settings.llm_provider == "ollama":
        return OllamaLLMAdapter(
            base_url=settings.ollama_base_url,
            model=settings.llm_model,
        )
    return HeuristicLLMAdapter()
