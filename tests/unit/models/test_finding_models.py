"""Pruebas unitarias para los modelos del Módulo 3 en app/models/findings/."""

import pytest
from pydantic import ValidationError

from app.models import (
    AffectedParameter,
    ConfidenceLevel,
    ConfidenceScore,
    HttpMethod,
    ParameterLocation,
    SeverityLevel,
    VerificationEvidence,
    VerificationOutcome,
    VulnerabilityFinding,
    VulnerabilityType,
)

pytestmark = pytest.mark.unit


def test_confidence_score_from_percentage_maps_levels_correctly() -> None:
    """Asigna niveles discretos de certeza según los umbrales definidos."""
    assert ConfidenceScore.from_percentage(100, "DOM").level == ConfidenceLevel.CONFIRMED
    assert ConfidenceScore.from_percentage(85, "Boolean").level == ConfidenceLevel.HIGH
    assert ConfidenceScore.from_percentage(60, "Time").level == ConfidenceLevel.MEDIUM
    assert ConfidenceScore.from_percentage(35, "Anomaly").level == ConfidenceLevel.LOW
    assert ConfidenceScore.from_percentage(10, "Note").level == ConfidenceLevel.INFO


def test_vulnerability_finding_validates_cwe_pattern_and_outcome() -> None:
    """Valida formato CWE-XX y estructura completa de VulnerabilityFinding."""
    affected = AffectedParameter(
        operation_key="GET /api/search",
        path="/api/search",
        method=HttpMethod.GET,
        parameter_name="q",
        location=ParameterLocation.QUERY,
    )
    evidence = VerificationEvidence(technique="error_based", payload="'", status_code=500)
    confidence = ConfidenceScore.from_percentage(100, "Error SQL nativo")

    finding = VulnerabilityFinding(
        title="SQL Injection en q",
        vulnerability_type=VulnerabilityType.SQL_INJECTION,
        cwe_id="CWE-89",
        severity=SeverityLevel.CRITICAL,
        cvss_score=9.8,
        confidence=confidence,
        affected=affected,
        evidence=evidence,
        remediation="Usar Prepared Statements.",
    )
    outcome = VerificationOutcome(vulnerable=True, finding=finding, detected_dbms="PostgreSQL", probes_sent=1)
    assert outcome.vulnerable is True
    assert outcome.finding is not None and outcome.finding.cwe_id == "CWE-89"

    with pytest.raises(ValidationError):
        VulnerabilityFinding(
            title="Bad CWE",
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            cwe_id="89",
            severity=SeverityLevel.HIGH,
            cvss_score=7.5,
            confidence=confidence,
            affected=affected,
            evidence=evidence,
            remediation="Fix",
        )
