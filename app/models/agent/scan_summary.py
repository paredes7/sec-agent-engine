"""Modelo de resumen consolidado de auditoría producido por el Orquestador IA."""

from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.agent.reasoning import ReActStep
from app.models.findings import VulnerabilityFinding


class ScanSummary(BaseModel):
    """Resultado integral de ejecutar el agente autónomo sobre una API completa."""

    model_config = ConfigDict(str_strip_whitespace=True)

    scan_id: str = Field(..., min_length=1)
    target_url: str = Field(..., min_length=1)
    api_title: str = Field(default="Untitled API")
    endpoints_analyzed: int = Field(default=0, ge=0)
    parameters_tested: int = Field(default=0, ge=0)
    total_probes_sent: int = Field(default=0, ge=0)
    detected_dbms: Optional[str] = Field(default=None)
    waf_detected: bool = Field(default=False)
    waf_vendor: Optional[str] = Field(default=None)
    findings: List[VulnerabilityFinding] = Field(default_factory=list)
    reasoning_trace: List[ReActStep] = Field(default_factory=list)
