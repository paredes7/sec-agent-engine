"""Excepciones de dominio para el Módulo 4 (Agente IA ReAct)."""


class AgentModuleError(Exception):
    """Error base en la capa de orquestación cognitiva del agente."""


class AgentLLMError(AgentModuleError):
    """Error al comunicarse con el proveedor LLM o interpretar su decisión."""
