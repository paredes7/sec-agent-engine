"""Modelo de instantánea de respuesta HTTP capturada por el Módulo 2."""

from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.enums import HttpMethod


class HttpResponseSnapshot(BaseModel):
    """Captura normalizada de una respuesta HTTP individual para análisis diferencial."""

    model_config = ConfigDict(str_strip_whitespace=False)

    url: str = Field(..., min_length=1, description="URL completa solicitada.")
    method: HttpMethod = Field(..., description="Método HTTP utilizado.")
    status_code: int = Field(..., ge=100, le=599, description="Código de estado HTTP.")
    latency_ms: float = Field(..., ge=0.0, description="Tiempo de respuesta medido en milisegundos.")
    headers: Dict[str, str] = Field(
        default_factory=dict, description="Cabeceras HTTP normalizadas en minúsculas."
    )
    body_text: str = Field(default="", description="Cuerpo textual de la respuesta.")
    body_length: int = Field(default=0, ge=0, description="Longitud del cuerpo en bytes.")
    content_type: str = Field(default="", description="Valor de la cabecera Content-Type.")

    @field_validator("method", mode="before")
    @classmethod
    def normalize_method(cls, value: object) -> object:
        """Normaliza métodos HTTP a mayúsculas."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("headers", mode="before")
    @classmethod
    def lowercase_headers(cls, value: object) -> Dict[str, str]:
        """Normaliza los nombres de cabeceras HTTP a minúsculas."""
        if not isinstance(value, dict):
            return {}
        return {str(k).strip().lower(): str(v) for k, v in value.items()}

    @model_validator(mode="after")
    def populate_derived_fields(self) -> "HttpResponseSnapshot":
        """Completa content_type y body_length a partir de headers/body si se omitieron."""
        if not self.content_type and "content-type" in self.headers:
            self.content_type = self.headers["content-type"]
        if self.body_length == 0 and self.body_text:
            self.body_length = len(self.body_text.encode("utf-8"))
        return self

    def header_value(self, name: str) -> Optional[str]:
        """Consulta una cabecera sin sensibilidad a mayúsculas."""
        return self.headers.get(name.strip().lower())

    @property
    def is_json(self) -> bool:
        """Indica si el MIME type corresponde a JSON."""
        return "application/json" in self.content_type.lower()

    @property
    def is_html(self) -> bool:
        """Indica si el MIME type corresponde a HTML."""
        return "text/html" in self.content_type.lower()
