"""Verificador SQLi Fase 1: Detección basada en errores nativos (Error-Based)."""

import re
from typing import Dict, List, Optional, Tuple

from app.core import AsyncSecurityHttpClient
from app.models import (
    AffectedParameter,
    BaselineMetrics,
    ConfidenceScore,
    EndpointDefinition,
    ParameterDefinition,
    SeverityLevel,
    VerificationEvidence,
    VulnerabilityFinding,
    VulnerabilityType,
)
from app.utils import (
    SQLI_ERROR_PROBES_NUMERIC,
    SQLI_ERROR_PROBES_STRING,
    SQL_ERROR_PATTERNS,
)
from app.verifiers.sqli._probe_helper import send_sqli_probe

_COMPILED_ERROR_PATTERNS: Dict[str, Tuple[re.Pattern[str], ...]] = {
    dbms: tuple(re.compile(pat, re.IGNORECASE) for pat in patterns)
    for dbms, patterns in SQL_ERROR_PATTERNS.items()
}


def find_sql_error_signature(body_text: str) -> Optional[Tuple[str, str]]:
    """Busca firmas de error SQL en el cuerpo HTTP y retorna (SGBD, patrón)."""
    if not body_text:
        return None
    for dbms, patterns in _COMPILED_ERROR_PATTERNS.items():
        for regex in patterns:
            match = regex.search(body_text)
            if match:
                return dbms, match.group(0)
    return None


async def run_error_based_check(
    client: AsyncSecurityHttpClient,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
) -> Tuple[Optional[VulnerabilityFinding], Optional[str], int, bool]:
    """Ejecuta sondas de ruptura sintáctica y busca errores SQL nuevos respecto al baseline."""
    is_numeric = param.data_type in {"integer", "number"}
    probes = SQLI_ERROR_PROBES_NUMERIC if is_numeric else SQLI_ERROR_PROBES_STRING

    baseline_sig = find_sql_error_signature(baseline.normalized_body)
    probes_sent = 0
    waf_blocked = False
    detected_dbms: Optional[str] = None

    for probe in probes:
        result, curl_cmd = await send_sqli_probe(client, endpoint, base_url, param, probe)
        probes_sent += 1
        if result.waf_status.detected:
            waf_blocked = True

        sig = find_sql_error_signature(result.snapshot.body_text)
        if sig is None:
            continue

        dbms, matched_text = sig
        detected_dbms = dbms
        # Evita falso positivo si el error ya existía naturalmente en el baseline
        if baseline_sig is not None and baseline_sig[0] == dbms:
            continue

        score = 90 if baseline.is_naturally_failing else 100
        finding = VulnerabilityFinding(
            title=f"SQL Injection (Error-Based) en parámetro '{param.name}'",
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            cwe_id="CWE-89",
            severity=SeverityLevel.CRITICAL,
            cvss_score=9.8,
            confidence=ConfidenceScore.from_percentage(
                score,
                f"Firma nativa de {dbms} ('{matched_text}') provocada por sonda '{probe}', ausente en línea base.",
            ),
            affected=AffectedParameter(
                operation_key=endpoint.operation_key,
                path=endpoint.path,
                method=endpoint.method,
                parameter_name=param.name,
                location=param.location,
            ),
            evidence=VerificationEvidence(
                technique="error_based",
                payload=probe,
                detected_dbms=dbms,
                status_code=result.snapshot.status_code,
                reproduction_curl=curl_cmd,
                details={"matched_signature": matched_text},
            ),
            remediation="Implementar consultas parametrizadas (Prepared Statements) o enlaces seguros en el ORM.",
        )
        return finding, detected_dbms, probes_sent, waf_blocked

    return None, detected_dbms, probes_sent, waf_blocked
