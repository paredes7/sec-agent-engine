"""Modelos de hallazgos verificados, evidencias técnicas y resultados de sonda."""

from enum import Enum
from typing import Any, Dict, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import HttpMethod, ParameterLocation
from app.models.findings.confidence import ConfidenceScore


class VulnerabilityType(str, Enum):
    """Tipos de vulnerabilidades OWASP cubiertas por el motor."""

    SQL_INJECTION = "SQL Injection"
    XSS_REFLECTED = "Reflected Cross-Site Scripting"
    XSS_STORED = "Stored Cross-Site Scripting"
    XSS_DOM = "DOM-Based Cross-Site Scripting"


class SeverityLevel(str, Enum):
    """Escala estándar de severidad CVSS."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AffectedParameter(BaseModel):
    """Identifica el punto exacto de la API donde se comprobó la falla."""

    model_config = ConfigDict(str_strip_whitespace=True)

    operation_key: str = Field(..., min_length=1)
    path: str = Field(..., min_length=1)
    method: HttpMethod
    parameter_name: str = Field(..., min_length=1)
    location: ParameterLocation


class VerificationEvidence(BaseModel):
    """Evidencia técnica reproducible capturada durante la verificación."""

    model_config = ConfigDict(str_strip_whitespace=False)

    technique: str = Field(
        ..., min_length=1, description="Técnica determinista (error_based, boolean_differential, etc.)."
    )
    payload: str = Field(..., description="Vector de prueba exacto utilizado.")
    detected_dbms: Optional[str] = Field(
        default=None, description="SGBD identificado cuando aplica (ej. PostgreSQL)."
    )
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    reproduction_curl: str = Field(
        default="", description="Comando curl listo para reproducción manual."
    )
    details: Dict[str, Any] = Field(
        default_factory=dict, description="Métricas comparativas (similitud, latencias, etc.)."
    )


class VulnerabilityFinding(BaseModel):
    """Hallazgo estructurado de vulnerabilidad listo para reporte y trazabilidad."""

    model_config = ConfigDict(str_strip_whitespace=True)

    title: str = Field(..., min_length=1)
    vulnerability_type: VulnerabilityType
    cwe_id: str = Field(..., pattern=r"^CWE-\d+$")
    severity: SeverityLevel
    cvss_score: float = Field(..., ge=0.0, le=10.0)
    confidence: ConfidenceScore
    affected: AffectedParameter
    evidence: VerificationEvidence
    remediation: str = Field(..., min_length=1)


class VerificationOutcome(BaseModel):
    """Resultado consolidado de ejecutar un verificador sobre un parámetro."""

    model_config = ConfigDict(str_strip_whitespace=True)

    vulnerable: bool = Field(default=False)
    finding: Optional[VulnerabilityFinding] = Field(default=None)
    detected_dbms: Optional[str] = Field(default=None)
    probes_sent: int = Field(default=0, ge=0)
    waf_blocked: bool = Field(default=False)
    notes: str = Field(default="")
