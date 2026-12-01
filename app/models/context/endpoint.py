"""Modelo de dominio para operaciones y endpoints HTTP."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.context.parameter import ParameterDefinition
from app.models.enums import HttpMethod, ParameterLocation


class EndpointDefinition(BaseModel):
    """Modelo canónico de un endpoint listo para calibración de línea base y auditoría."""

    model_config = ConfigDict(str_strip_whitespace=True)

    path: str = Field(..., min_length=1, description="Ruta relativa normalizada (ej. /api/users).")
    method: HttpMethod = Field(..., description="Método HTTP de la operación.")
    operation_id: Optional[str] = Field(default=None, description="Identificador único OpenAPI.")
    summary: Optional[str] = Field(default=None, description="Resumen breve de la operación.")
    description: Optional[str] = Field(default=None, description="Descripción funcional detallada.")
    tags: List[str] = Field(default_factory=list, description="Etiquetas de agrupación del dominio.")
    parameters: List[ParameterDefinition] = Field(
        default_factory=list, description="Parámetros de entrada extraídos."
    )
    content_type: Optional[str] = Field(
        default=None, description="Media type del cuerpo (ej. application/json)."
    )
    request_body_schema: Optional[Dict[str, Any]] = Field(
        default=None, description="Esquema JSON resuelto del cuerpo de la petición."
    )
    auth_required: bool = Field(
        default=False, description="Indica si el endpoint exige credenciales válidas."
    )
    auth_schemes: List[str] = Field(
        default_factory=list, description="Nombres de esquemas de seguridad aplicables."
    )
    depends_on: List[str] = Field(
        default_factory=list,
        description="Operaciones que deben ejecutarse antes (ej. 'POST /auth/login').",
    )
    stored_sink_targets: List[str] = Field(
        default_factory=list,
        description="Endpoints GET donde podrían renderizarse datos guardados aquí (Stored XSS).",
    )

    @field_validator("method", mode="before")
    @classmethod
    def normalize_method(cls, value: Any) -> Any:
        """Convierte cadenas de método HTTP a mayúsculas antes de validar el Enum."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("path")
    @classmethod
    def normalize_path(cls, value: str) -> str:
        """Garantiza que toda ruta comience con '/' y carezca de espacios."""
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        return cleaned

    @model_validator(mode="after")
    def validate_endpoint_consistency(self) -> "EndpointDefinition":
        """Verifica unicidad de parámetros por ubicación y coherencia de autenticación."""
        seen: set[tuple[str, ParameterLocation]] = set()
        for param in self.parameters:
            key = (param.name, param.location)
            if key in seen:
                raise ValueError(
                    f"Parámetro duplicado '{param.name}' en ubicación '{param.location.value}' "
                    f"para '{self.operation_key}'."
                )
            seen.add(key)

        if self.auth_schemes and not self.auth_required:
            self.auth_required = True

        return self

    @property
    def operation_key(self) -> str:
        """Identificador canónico único de la operación (ej. 'GET /api/products/search')."""
        return f"{self.method.value} {self.path}"

    def get_parameters_by_location(
        self, location: ParameterLocation
    ) -> List[ParameterDefinition]:
        """Retorna los parámetros filtrados por su ubicación HTTP."""
        return [param for param in self.parameters if param.location == location]
