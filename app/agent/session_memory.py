"""Memoria contextual dinámica compartida durante una sesión de auditoría."""

from typing import Any, Dict, List, Optional, Tuple

from app.models import ReActStep, VulnerabilityFinding


class SessionMemory:
    """Almacena hallazgos, SGBD detectado, estado WAF y trazas de una auditoría."""

    def __init__(self, scan_id: str) -> None:
        self.scan_id = scan_id
        self.detected_dbms: Optional[str] = None
        self.waf_active: bool = False
        self.waf_vendor: Optional[str] = None
        self.blocked_payload_hints: List[str] = []
        self.total_probes_sent: int = 0
        self.parameters_tested: int = 0
        self.findings: List[VulnerabilityFinding] = []
        self.reasoning_trace: List[ReActStep] = []
        self.created_resource_ids: Dict[str, Any] = {}
        self._finding_index: Dict[Tuple[str, str, str], int] = {}

    def record_dbms(self, dbms: Optional[str]) -> None:
        """Registra el motor de base de datos descubierto para acelerar pruebas futuras."""
        if dbms and not self.detected_dbms:
            self.detected_dbms = dbms

    def record_waf(
        self, waf_vendor: Optional[str] = None, blocked_payload: Optional[str] = None
    ) -> None:
        """Registra activación de WAF y patrones bloqueados para activar evasión."""
        self.waf_active = True
        if waf_vendor and not self.waf_vendor:
            self.waf_vendor = waf_vendor
        if blocked_payload and blocked_payload not in self.blocked_payload_hints:
            self.blocked_payload_hints.append(blocked_payload)

    def add_finding(self, finding: VulnerabilityFinding) -> bool:
        """Agrega un hallazgo deduplicado por (endpoint, parámetro, CWE); actualiza si mejora certeza."""
        key = (
            finding.affected.operation_key,
            finding.affected.parameter_name,
            finding.cwe_id,
        )
        if key in self._finding_index:
            pos = self._finding_index[key]
            existing = self.findings[pos]
            if finding.confidence.score_percentage > existing.confidence.score_percentage:
                self.findings[pos] = finding
                return True
            return False

        self._finding_index[key] = len(self.findings)
        self.findings.append(finding)
        if finding.evidence.detected_dbms:
            self.record_dbms(finding.evidence.detected_dbms)
        return True

    def record_step(self, step: ReActStep) -> None:
        """Agrega un paso auditable al historial ReAct."""
        self.reasoning_trace.append(step)

    def increment_probes(self, count: int) -> None:
        """Acumula el número total de sondas HTTP enviadas."""
        if count > 0:
            self.total_probes_sent += count

    def to_prompt_context(self) -> str:
        """Resume el conocimiento acumulado en texto compacto para el LLM."""
        dbms_info = self.detected_dbms or "Desconocido aún"
        waf_info = (
            f"Activo ({self.waf_vendor or 'Genérico'})" if self.waf_active else "No detectado"
        )
        blocked_str = ", ".join(self.blocked_payload_hints[-5:]) or "Ninguno"
        return (
            f"SGBD detectado: {dbms_info} | "
            f"WAF: {waf_info} | "
            f"Patrones bloqueados recientes: {blocked_str} | "
            f"Hallazgos confirmados hasta ahora: {len(self.findings)}"
        )
