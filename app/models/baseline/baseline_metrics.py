"""Modelo de métricas estadísticas de Línea Base (Baseline) por endpoint."""

from typing import Dict, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.models.baseline.waf import WafStatus
from app.models.enums import HttpMethod


class BaselineMetrics(BaseModel):
    """Referencia estadística y estructural del endpoint bajo tráfico legítimo."""

    model_config = ConfigDict(str_strip_whitespace=False)

    operation_key: str = Field(
        ..., min_length=1, description="Clave única del endpoint (ej. 'GET /api/products/search')."
    )
    endpoint_path: str = Field(..., min_length=1, description="Ruta normalizada del endpoint.")
    http_method: HttpMethod = Field(..., description="Método HTTP calibrado.")
    sample_count: int = Field(
        default=1, ge=1, description="Cantidad de peticiones benignas promediadas."
    )
    status_code: int = Field(..., ge=100, le=599, description="Código HTTP predominante en reposo.")
    mean_latency_ms: float = Field(
        ..., ge=0.0, description="Latencia promedio de respuesta en milisegundos."
    )
    std_latency_ms: float = Field(
        default=0.0, ge=0.0, description="Desviación estándar de latencia para umbrales Time-Based."
    )
    body_length: int = Field(..., ge=0, description="Longitud representativa del cuerpo en bytes.")
    content_type: str = Field(default="", description="Tipo de contenido devuelto en reposo.")
    headers: Dict[str, str] = Field(
        default_factory=dict, description="Cabeceras HTTP capturadas en minúsculas."
    )
    normalized_body: str = Field(
        default="", description="Cuerpo limpio sin ruido volátil (UUIDs, fechas, nonces)."
    )
    body_hash: str = Field(
        ..., min_length=1, description="Hash SHA-256 del cuerpo normalizado."
    )
    csp_header: Optional[str] = Field(
        default=None, description="Política Content-Security-Policy observada."
    )
    nosniff_enabled: bool = Field(
        default=False, description="Indica si X-Content-Type-Options es 'nosniff'."
    )
    waf_status: WafStatus = Field(
        default_factory=WafStatus, description="Estado de cortafuegos detectado durante calibración."
    )
    is_naturally_failing: bool = Field(
        default=False, description="True si el endpoint ya respondía con error 5xx en reposo."
    )

    @field_validator("http_method", mode="before")
    @classmethod
    def normalize_method(cls, value: object) -> object:
        """Normaliza métodos HTTP a mayúsculas."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @model_validator(mode="after")
    def derive_security_flags(self) -> "BaselineMetrics":
        """Deriva banderas de seguridad y fallo natural desde código y cabeceras."""
        self.is_naturally_failing = self.status_code >= 500
        if self.csp_header is None and "content-security-policy" in self.headers:
            self.csp_header = self.headers["content-security-policy"]
        xcto = self.headers.get("x-content-type-options", "").lower()
        if "nosniff" in xcto:
            self.nosniff_enabled = True
        return self
