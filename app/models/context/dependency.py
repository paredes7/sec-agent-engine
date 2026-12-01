"""Modelo de dominio para aristas del grafo de dependencias entre endpoints."""

from pydantic import BaseModel, ConfigDict, Field


class DependencyEdge(BaseModel):
    """Arista dirigida que modela una precondición o relación de estado entre endpoints."""

    model_config = ConfigDict(str_strip_whitespace=True)

    source_operation: str = Field(
        ..., description="Operación previa requerida (ej. 'POST /api/orders')."
    )
    target_operation: str = Field(
        ..., description="Operación dependiente o de lectura (ej. 'GET /api/orders/{id}')."
    )
    reason: str = Field(
        ..., description="Motivo de la relación (auth_session, resource_creation, stored_xss_sink)."
    )
