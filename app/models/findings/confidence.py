"""Modelo de puntuación y matriz de certeza (Confidence Scoring) del Módulo 3."""

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class ConfidenceLevel(str, Enum):
    """Niveles estandarizados de certeza sobre un hallazgo de seguridad."""

    CONFIRMED = "CONFIRMED"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ConfidenceScore(BaseModel):
    """Calificación cuantitativa y cualitativa de certeza anti-falsos positivos."""

    model_config = ConfigDict(str_strip_whitespace=True)

    level: ConfidenceLevel = Field(..., description="Categoría discreta de confianza.")
    score_percentage: int = Field(
        ..., ge=0, le=100, description="Porcentaje auditable de certeza (0 a 100)."
    )
    justification: str = Field(
        ..., min_length=1, description="Explicación determinista de la evidencia observada."
    )

    @classmethod
    def from_percentage(cls, score_percentage: int, justification: str) -> "ConfidenceScore":
        """Construye un ConfidenceScore derivando automáticamente su nivel."""
        clamped = max(0, min(100, score_percentage))
        if clamped >= 90:
            level = ConfidenceLevel.CONFIRMED
        elif clamped >= 75:
            level = ConfidenceLevel.HIGH
        elif clamped >= 50:
            level = ConfidenceLevel.MEDIUM
        elif clamped >= 25:
            level = ConfidenceLevel.LOW
        else:
            level = ConfidenceLevel.INFO

        return cls(level=level, score_percentage=clamped, justification=justification)
