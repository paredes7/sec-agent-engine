"""Modelo de estado para detección de WAF y Rate Limiting."""

from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class WafStatus(BaseModel):
    """Describe si se detectó un Web Application Firewall o limitación de tasa."""

    model_config = ConfigDict(str_strip_whitespace=True)

    detected: bool = Field(
        default=False, description="Indica si hay presencia activa de WAF o bloqueo."
    )
    vendor: Optional[str] = Field(
        default=None, description="Proveedor inferido (Cloudflare, AWS WAF, ModSecurity, etc.)."
    )
    rate_limited: bool = Field(
        default=False, description="Indica si se recibió HTTP 429 o límite de peticiones."
    )
    recommended_delay_seconds: float = Field(
        default=0.0, ge=0.0, description="Pausa sugerida antes de la siguiente petición."
    )
    evidence: List[str] = Field(
        default_factory=list, description="Señales observadas (cabeceras, firmas o códigos HTTP)."
    )
