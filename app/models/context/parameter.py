"""Modelo de dominio para parámetros de entrada HTTP."""

from typing import Any, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import ParameterLocation


class ParameterDefinition(BaseModel):
    """Representa un parámetro de entrada potencialmente inyectable."""

    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(..., min_length=1, description="Nombre exacto del parámetro o campo.")
    location: ParameterLocation = Field(..., description="Ubicación en la petición HTTP.")
    data_type: str = Field(default="string", description="Tipo de dato primitivo esperado.")
    data_format: Optional[str] = Field(
        default=None, description="Formato semántico (ej. uuid, email, int64)."
    )
    required: bool = Field(default=False, description="Indica si el parámetro es obligatorio.")
    description: Optional[str] = Field(
        default=None, description="Descripción semántica útil para el razonamiento IA."
    )
    default_value: Optional[Any] = Field(default=None, description="Valor por defecto declarado.")
    example: Optional[Any] = Field(default=None, description="Valor de ejemplo para calibración.")
    enum_values: List[Any] = Field(
        default_factory=list, description="Valores permitidos cuando existe restricción enum."
    )

    @field_validator("data_type")
    @classmethod
    def normalize_data_type(cls, value: str) -> str:
        """Normaliza el nombre del tipo de dato a minúsculas."""
        normalized = value.strip().lower()
        return normalized or "string"
