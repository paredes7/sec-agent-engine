"""Verificador SQLi Fase 3: Detección estadística basada en tiempo (Time-Based Blind)."""

from typing import Dict, List, Optional, Tuple

from app.core import AsyncSecurityHttpClient, generate_benign_value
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


def _time_payload_templates(
    param: ParameterDefinition,
    sleep_seconds: float,
    preferred_dbms: Optional[str] = None,
) -> List[Tuple[str, str, str]]:
    """Retorna lista de (SGBD, payload_TRUE_sleep, payload_FALSE_nosleep)."""
    sleep_val = int(sleep_seconds) if float(sleep_seconds).is_integer() else sleep_seconds
    base_val = generate_benign_value(param)
    is_numeric = param.data_type in {"integer", "number"}
    prefix = f"{base_val} " if is_numeric else f"{base_val}' "

    templates: Dict[str, Tuple[str, str]] = {
        "PostgreSQL": (
            f"{prefix}AND (SELECT CASE WHEN (1=1) THEN pg_sleep({sleep_val}) ELSE pg_sleep(0) END) IS NULL -- ",
            f"{prefix}AND (SELECT CASE WHEN (1=2) THEN pg_sleep({sleep_val}) ELSE pg_sleep(0) END) IS NULL -- ",
        ),
        "MySQL": (
            f"{prefix}AND IF(1=1, SLEEP({sleep_val}), 0) -- ",
            f"{prefix}AND IF(1=2, SLEEP({sleep_val}), 0) -- ",
        ),
        "MSSQL": (
            f"{prefix}AND 1=(CASE WHEN (1=1) THEN (SELECT 1 WHERE 1=1); WAITFOR DELAY '0:0:{int(max(1, round(sleep_seconds)))}' ELSE 1 END) -- ",
            f"{prefix}AND 1=(CASE WHEN (1=2) THEN 1 ELSE 1 END) -- ",
        ),
    }

    if preferred_dbms and preferred_dbms in templates:
        t_true, t_false = templates[preferred_dbms]
        return [(preferred_dbms, t_true, t_false)]

    return [(dbms, pair[0], pair[1]) for dbms, pair in templates.items()]


def compute_latency_threshold_ms(
    baseline: BaselineMetrics,
    sleep_seconds: float,
    tolerance_seconds: float = 0.5,
) -> float:
    """Calcula el umbral estadístico mínimo para atribuir retardo a una inyección."""
    statistical_bound = baseline.mean_latency_ms + (3.0 * baseline.std_latency_ms)
    effective_sleep_ms = max(0.0, (sleep_seconds - tolerance_seconds) * 1000.0)
    delay_bound = baseline.mean_latency_ms + effective_sleep_ms
    return round(max(statistical_bound, delay_bound), 3)


async def run_time_based_check(
    client: AsyncSecurityHttpClient,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    preferred_dbms: Optional[str] = None,
    sleep_seconds: float = 4.0,
    tolerance_seconds: float = 0.5,
) -> Tuple[Optional[VulnerabilityFinding], int, bool]:
    """Ejecuta pruebas Time-Based con control negativo obligatorio (1=2)."""
    threshold_ms = compute_latency_threshold_ms(baseline, sleep_seconds, tolerance_seconds)
    probes_sent = 0
    waf_blocked = False

    for dbms, true_payload, false_payload in _time_payload_templates(
        param, sleep_seconds, preferred_dbms
    ):
        res_true, curl_true = await send_sqli_probe(client, endpoint, base_url, param, true_payload)
        probes_sent += 1
        if res_true.waf_status.detected:
            waf_blocked = True

        if res_true.snapshot.latency_ms < threshold_ms:
            continue

        # Control negativo obligatorio: condición falsa no debe provocar retardo
        res_false, _ = await send_sqli_probe(client, endpoint, base_url, param, false_payload)
        probes_sent += 1
        if res_false.waf_status.detected:
            waf_blocked = True

        if res_false.snapshot.latency_ms >= threshold_ms:
            continue

        # Segunda ronda positiva para descartar congestión momentánea
        res_confirm, _ = await send_sqli_probe(client, endpoint, base_url, param, true_payload)
        probes_sent += 1
        if res_confirm.waf_status.detected:
            waf_blocked = True

        if res_confirm.snapshot.latency_ms < threshold_ms:
            continue

        finding = VulnerabilityFinding(
            title=f"SQL Injection (Time-Based Blind - {dbms}) en parámetro '{param.name}'",
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            cwe_id="CWE-89",
            severity=SeverityLevel.HIGH,
            cvss_score=8.6,
            confidence=ConfidenceScore.from_percentage(
                70,
                (
                    f"Retardo condicional {dbms} confirmado en 2 rondas TRUE "
                    f"({res_true.snapshot.latency_ms}ms y {res_confirm.snapshot.latency_ms}ms >= umbral {threshold_ms}ms) "
                    f"con control negativo FALSE rápido ({res_false.snapshot.latency_ms}ms)."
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
                technique="time_based",
                payload=true_payload,
                detected_dbms=dbms,
                status_code=res_true.snapshot.status_code,
                reproduction_curl=curl_true,
                details={
                    "baseline_mean_ms": baseline.mean_latency_ms,
                    "threshold_ms": threshold_ms,
                    "true_latency_ms": res_true.snapshot.latency_ms,
                    "confirm_latency_ms": res_confirm.snapshot.latency_ms,
                    "false_control_latency_ms": res_false.snapshot.latency_ms,
                },
            ),
            remediation="Implementar sentencias SQL parametrizadas y restringir permisos de ejecución del usuario de BD.",
        )
        return finding, probes_sent, waf_blocked

    return None, probes_sent, waf_blocked
