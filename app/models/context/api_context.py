"""Modelo raíz de especificación contextual devuelto por el Módulo 1."""

from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.context.auth import AuthDependency
from app.models.context.dependency import DependencyEdge
from app.models.context.endpoint import EndpointDefinition
from app.models.enums import SourceFormat


class ApiContextSpec(BaseModel):
    """Contrato completo y ordenado devuelto por el Módulo 1."""

    model_config = ConfigDict(str_strip_whitespace=True)

    title: str = Field(default="Untitled API", description="Nombre de la aplicación o API.")
    version: str = Field(default="1.0.0", description="Versión declarada de la especificación.")
    base_url: Optional[str] = Field(default=None, description="URL base del servidor objetivo.")
    source_format: SourceFormat = Field(..., description="Formato documental de origen.")
    auth_flows: List[AuthDependency] = Field(
        default_factory=list, description="Flujos y esquemas de autenticación detectados."
    )
    endpoints: List[EndpointDefinition] = Field(
        default_factory=list, description="Endpoints ordenados topológicamente según dependencias."
    )
    dependency_edges: List[DependencyEdge] = Field(
        default_factory=list, description="Aristas del grafo de dependencias y estado."
    )

    @field_validator("base_url")
    @classmethod
    def normalize_base_url(cls, value: Optional[str]) -> Optional[str]:
        """Elimina barras finales redundantes en la URL base."""
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) > 1:
            cleaned = cleaned.rstrip("/")
        return cleaned or None

    @model_validator(mode="after")
    def validate_unique_operations(self) -> "ApiContextSpec":
        """Garantiza que no existan operaciones duplicadas (mismo método y ruta)."""
        seen: set[str] = set()
        for endpoint in self.endpoints:
            op_key = endpoint.operation_key
            if op_key in seen:
                raise ValueError(f"Operación duplicada en el contexto de API: '{op_key}'.")
            seen.add(op_key)
        return self

    def get_endpoint(self, operation_key: str) -> Optional[EndpointDefinition]:
        """Busca un endpoint por su clave canónica (ej. 'GET /api/users')."""
        normalized = operation_key.strip()
        for endpoint in self.endpoints:
            if endpoint.operation_key == normalized:
                return endpoint
        return None
