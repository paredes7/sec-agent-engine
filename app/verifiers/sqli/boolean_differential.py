"""Verificador SQLi Fase 2: Detección diferencial booleana (Boolean-Based Blind)."""

from difflib import SequenceMatcher
from typing import List, Optional, Tuple

from app.core import (
    AsyncSecurityHttpClient,
    generate_benign_value,
    normalize_response_body,
)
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
from app.verifiers.sqli._probe_helper import send_sqli_probe


def compute_text_similarity(text_a: str, text_b: str) -> float:
    """Calcula similitud estructural normalizada entre 0.0 y 1.0."""
    if text_a == text_b:
        return 1.0
    if not text_a and not text_b:
        return 1.0
    return round(SequenceMatcher(None, text_a, text_b).ratio(), 4)


def _boolean_payload_families(
    param: ParameterDefinition,
) -> List[List[Tuple[str, str]]]:
    """Genera familias de pares (TRUE, FALSE) con ronda inicial y ronda de confirmación."""
    base_val = generate_benign_value(param)
    if param.data_type in {"integer", "number"}:
        num = base_val if isinstance(base_val, (int, float)) else 1
        return [
            [
                (f"{num} AND 1=1", f"{num} AND 1=2"),
                (f"{num} AND 7=7", f"{num} AND 7=8"),
            ]
        ]

    text = str(base_val)
    return [
        [
            (f"{text}' AND '1'='1", f"{text}' AND '1'='2"),
            (f"{text}' AND '7'='7", f"{text}' AND '7'='8"),
        ],
        [
            (f"{text}' AND 1=1 -- ", f"{text}' AND 1=2 -- "),
            (f"{text}' AND 7=7 -- ", f"{text}' AND 7=8 -- "),
        ],
    ]


async def _evaluate_pair(
    client: AsyncSecurityHttpClient,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    true_payload: str,
    false_payload: str,
    true_threshold: float,
    false_threshold: float,
) -> Tuple[bool, float, float, int, str, int, bool]:
    """Evalúa un par lógico (TRUE, FALSE) contra el baseline y retorna métricas."""
    res_true, curl_true = await send_sqli_probe(client, endpoint, base_url, param, true_payload)
    res_false, _ = await send_sqli_probe(client, endpoint, base_url, param, false_payload)

    waf_blocked = res_true.waf_status.detected or res_false.waf_status.detected
    norm_true = normalize_response_body(res_true.snapshot.body_text)
    norm_false = normalize_response_body(res_false.snapshot.body_text)

    sim_true = compute_text_similarity(norm_true, baseline.normalized_body)
    sim_false = compute_text_similarity(norm_false, baseline.normalized_body)

    passed = (
        res_true.snapshot.status_code == baseline.status_code
        and sim_true >= true_threshold
        and sim_false <= false_threshold
    )
    return (
        passed,
        sim_true,
        sim_false,
        res_true.snapshot.status_code,
        curl_true,
        2,
        waf_blocked,
    )


async def run_boolean_differential_check(
    client: AsyncSecurityHttpClient,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    true_threshold: float = 0.95,
    false_threshold: float = 0.75,
) -> Tuple[Optional[VulnerabilityFinding], int, bool]:
    """Ejecuta verificación booleana con doble confirmación para evitar ruido dinámico."""
    probes_sent = 0
    waf_blocked = False

    for family in _boolean_payload_families(param):
        round1_true, round1_false = family[0]
        passed_1, sim_t1, sim_f1, status_1, curl_1, sent_1, waf_1 = await _evaluate_pair(
            client, endpoint, param, base_url, baseline,
            round1_true, round1_false, true_threshold, false_threshold,
        )
        probes_sent += sent_1
        waf_blocked = waf_blocked or waf_1
        if not passed_1:
            continue

        # Doble confirmación con operandos independientes (7=7 vs 7=8)
        round2_true, round2_false = family[1]
        passed_2, sim_t2, sim_f2, _, _, sent_2, waf_2 = await _evaluate_pair(
            client, endpoint, param, base_url, baseline,
            round2_true, round2_false, true_threshold, false_threshold,
        )
        probes_sent += sent_2
        waf_blocked = waf_blocked or waf_2
        if not passed_2:
            continue

        finding = VulnerabilityFinding(
            title=f"SQL Injection (Boolean-Based Blind) en parámetro '{param.name}'",
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            cwe_id="CWE-89",
            severity=SeverityLevel.CRITICAL,
            cvss_score=9.8,
            confidence=ConfidenceScore.from_percentage(
                85,
                (
                    f"Invariante booleana confirmada en 2 rondas: "
                    f"R1(TRUE={sim_t1}, FALSE={sim_f1}), R2(TRUE={sim_t2}, FALSE={sim_f2})."
                ),
            ),
            affected=AffectedParameter(
                operation_key=endpoint.operation_key,
                path=endpoint.path,
                method=endpoint.method,
                parameter_name=param.name,
                location=param.location,
            ),
            evidence=VerificationEvidence(
                technique="boolean_differential",
                payload=round1_true,
                status_code=status_1,
                reproduction_curl=curl_1,
                details={
                    "payload_true": round1_true,
                    "payload_false": round1_false,
                    "similarity_true": sim_t1,
                    "similarity_false": sim_f1,
                    "confirmation_similarity_true": sim_t2,
                    "confirmation_similarity_false": sim_f2,
                },
            ),
            remediation="Utilizar consultas parametrizadas (Prepared Statements) y validación estricta de tipos.",
        )
        return finding, probes_sent, waf_blocked

    return None, probes_sent, waf_blocked
