"""Pruebas unitarias para app/agent/session_memory.py."""

import pytest

from app.agent import SessionMemory
from app.models import (
    AffectedParameter,
    ConfidenceScore,
    HttpMethod,
    ParameterLocation,
    SeverityLevel,
    VerificationEvidence,
    VulnerabilityFinding,
    VulnerabilityType,
)

pytestmark = pytest.mark.unit


def _make_finding(score: int, dbms: str | None = "PostgreSQL") -> VulnerabilityFinding:
    return VulnerabilityFinding(
        title="SQL Injection",
        vulnerability_type=VulnerabilityType.SQL_INJECTION,
        cwe_id="CWE-89",
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.8,
        confidence=ConfidenceScore.from_percentage(score, "Evidencia de prueba"),
        affected=AffectedParameter(
            operation_key="GET /api/search",
            path="/api/search",
            method=HttpMethod.GET,
            parameter_name="q",
            location=ParameterLocation.QUERY,
        ),
        evidence=VerificationEvidence(
            technique="error_based",
            payload="'",
            detected_dbms=dbms,
        ),
        remediation="Prepared Statements",
    )


def test_session_memory_deduplicates_and_upgrades_higher_confidence() -> None:
    """Evita hallazgos duplicados y actualiza solo si aumenta la certeza."""
    memory = SessionMemory("scan-mem")

    assert memory.add_finding(_make_finding(85, dbms="PostgreSQL")) is True
    assert memory.add_finding(_make_finding(70, dbms="PostgreSQL")) is False
    assert memory.add_finding(_make_finding(100, dbms="PostgreSQL")) is True
    assert len(memory.findings) == 1
    assert memory.findings[0].confidence.score_percentage == 100
    assert memory.detected_dbms == "PostgreSQL"


def test_session_memory_tracks_waf_and_formats_prompt_context() -> None:
    """Almacena WAF, patrones bloqueados y genera resumen textual para el LLM."""
    memory = SessionMemory("scan-waf")
    memory.record_dbms("MySQL")
    memory.record_waf("Cloudflare", "' OR 1=1 --")
    memory.record_waf("Cloudflare", "' OR 1=1 --")

    assert len(memory.blocked_payload_hints) == 1
    ctx = memory.to_prompt_context()
    assert "MySQL" in ctx
    assert "Cloudflare" in ctx
    assert "' OR 1=1 --" in ctx
