"""Modelos de decisión y traza del ciclo ReAct (Reasoning + Acting)."""

from typing import Any, Dict

from pydantic import BaseModel, ConfigDict, Field


class AgentDecision(BaseModel):
    """Decisión estructurada emitida por el adaptador LLM en un turno ReAct."""

    model_config = ConfigDict(str_strip_whitespace=True)

    thought: str = Field(..., min_length=1, description="Razonamiento técnico del agente.")
    tool_name: str = Field(..., min_length=1, description="Nombre de la herramienta a invocar.")
    tool_args: Dict[str, Any] = Field(
        default_factory=dict, description="Argumentos tipados para la herramienta."
    )
    done: bool = Field(
        default=False, description="Indica si el agente concluye la auditoría del parámetro."
    )


class ReActStep(BaseModel):
    """Registro auditable de una iteración completa Pensamiento -> Acción -> Observación."""

    model_config = ConfigDict(str_strip_whitespace=True)

    step_number: int = Field(..., ge=1)
    operation_key: str = Field(..., min_length=1)
    parameter_name: str = Field(..., min_length=1)
    thought: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    tool_args: Dict[str, Any] = Field(default_factory=dict)
    observation: str = Field(..., min_length=1)
    vulnerable_found: bool = Field(default=False)
