"""Modelo de solicitud entrante para iniciar una auditoría vía API REST."""

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import SourceFormat


class ScanCreateRequest(BaseModel):
    """Payload JSON recibido por POST /api/v1/scans."""

    model_config = ConfigDict(str_strip_whitespace=True)

    spec_content: str = Field(
        ...,
        min_length=1,
        description="Contenido textual del contrato OpenAPI (YAML/JSON) o tabla Markdown.",
    )
    source_format: SourceFormat = Field(
        default=SourceFormat.OPENAPI,
        description="Formato del contrato enviado ('openapi' o 'markdown').",
    )
    target_url: Optional[str] = Field(
        default=None,
        description="URL base de la aplicación objetivo (opcional si el contrato ya declara servers).",
    )
    use_heuristic: bool = Field(
        default=False,
        description="Si es True, ejecuta el planificador heurístico sin consumir API Key externa.",
    )
    enable_time_based: bool = Field(
        default=False,
        description="Habilita pruebas SQLi Time-Based además de Error y Boolean.",
    )
    use_playwright: bool = Field(
        default=False,
        description="Habilita verificación dinámica en navegador Chromium headless para XSS.",
    )
    baseline_samples: int = Field(default=2, ge=1, le=10)
    max_steps_per_param: int = Field(default=5, ge=1, le=20)

    @field_validator("target_url")
    @classmethod
    def normalize_target_url(cls, value: Optional[str]) -> Optional[str]:
        """Normaliza la URL objetivo eliminando barras finales."""
        if value is None:
            return None
        cleaned = value.strip().rstrip("/")
        return cleaned or None
