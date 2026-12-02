"""Manejadores de herramientas SQL Injection para el registro del Agente ReAct."""

from typing import Optional

from app.agent.session_memory import SessionMemory
from app.agent.tools.schemas import ToolExecutionResult
from app.core import AsyncSecurityHttpClient, build_benign_param_values, build_http_request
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
from app.verifiers import (
    GuardrailViolationError,
    build_reproduction_curl,
    validate_sqli_payload,
)
from app.verifiers.sqli import (
    find_sql_error_signature,
    run_boolean_differential_check,
    run_error_based_check,
    run_time_based_check,
)


async def handle_sqli_error(
    client: AsyncSecurityHttpClient,
    memory: SessionMemory,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
) -> ToolExecutionResult:
    """Ejecuta Error-Based SQLi y actualiza la memoria de sesión."""
    finding, dbms, sent, waf = await run_error_based_check(
        client, endpoint, param, base_url, baseline
    )
    memory.increment_probes(sent)
    if dbms:
        memory.record_dbms(dbms)
    if waf:
        memory.record_waf()
    if finding is not None:
        memory.add_finding(finding)
        return ToolExecutionResult(
            observation=f"VULNERABLE (Error-Based SQLi, {dbms}): {finding.confidence.justification}",
            vulnerable_found=True,
            probes_sent=sent,
        )
    return ToolExecutionResult(
        observation=f"Sin errores SQL nuevos tras {sent} sondas (WAF bloqueando: {waf}).",
        probes_sent=sent,
    )


async def handle_sqli_boolean(
    client: AsyncSecurityHttpClient,
    memory: SessionMemory,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
) -> ToolExecutionResult:
    """Ejecuta verificación diferencial booleana y registra hallazgos."""
    finding, sent, waf = await run_boolean_differential_check(
        client, endpoint, param, base_url, baseline
    )
    memory.increment_probes(sent)
    if waf:
        memory.record_waf()
    if finding is not None:
        memory.add_finding(finding)
        return ToolExecutionResult(
            observation=f"VULNERABLE (Boolean Differential SQLi): {finding.confidence.justification}",
            vulnerable_found=True,
            probes_sent=sent,
        )
    return ToolExecutionResult(
        observation=f"Sin diferencial booleano tras {sent} sondas (WAF bloqueando: {waf}).",
        probes_sent=sent,
    )


async def handle_sqli_time(
    client: AsyncSecurityHttpClient,
    memory: SessionMemory,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    preferred_dbms: Optional[str],
    sleep_seconds: float,
    tolerance_seconds: float,
) -> ToolExecutionResult:
    """Ejecuta Time-Based SQLi aprovechando el SGBD conocido en SessionMemory."""
    finding, sent, waf = await run_time_based_check(
        client,
        endpoint,
        param,
        base_url,
        baseline,
        preferred_dbms=preferred_dbms,
        sleep_seconds=sleep_seconds,
        tolerance_seconds=tolerance_seconds,
    )
    memory.increment_probes(sent)
    if waf:
        memory.record_waf()
    if finding is not None:
        memory.add_finding(finding)
        return ToolExecutionResult(
            observation=f"VULNERABLE (Time-Based SQLi): {finding.confidence.justification}",
            vulnerable_found=True,
            probes_sent=sent,
        )
    return ToolExecutionResult(
        observation=f"Sin anomalía temporal confirmada tras {sent} sondas.",
        probes_sent=sent,
    )


async def handle_custom_sqli_probe(
    client: AsyncSecurityHttpClient,
    memory: SessionMemory,
    endpoint: EndpointDefinition,
    param: ParameterDefinition,
    base_url: str,
    baseline: BaselineMetrics,
    payload: str,
) -> ToolExecutionResult:
    """Valida con guardrails y envía una sonda adaptativa propuesta por el LLM."""
    if not payload:
        return ToolExecutionResult(observation="Error: falta el argumento 'payload'.")
    try:
        safe_payload = validate_sqli_payload(payload)
    except GuardrailViolationError as exc:
        return ToolExecutionResult(observation=f"BLOQUEADO POR GUARDRAIL ÉTICO: {exc}")

    values = build_benign_param_values(endpoint, overrides={param.name: safe_payload})
    result = await client.send_endpoint(endpoint, base_url, param_values=values)
    memory.increment_probes(1)

    if result.waf_status.detected:
        memory.record_waf(result.waf_status.vendor, safe_payload)
        return ToolExecutionResult(
            observation=(
                f"Sonda adaptativa bloqueada por WAF ({result.waf_status.vendor or 'Genérico'}, "
                f"HTTP {result.snapshot.status_code}). Intenta codificación o comentarios alternativos."
            ),
            probes_sent=1,
        )

    sig = find_sql_error_signature(result.snapshot.body_text)
    baseline_sig = find_sql_error_signature(baseline.normalized_body)
    if sig is not None and (baseline_sig is None or baseline_sig[0] != sig[0]):
        dbms, matched = sig
        memory.record_dbms(dbms)
        auth_hint = {"Authorization": "<REDACTED>"} if endpoint.auth_required else None
        prep = build_http_request(endpoint, base_url, values, auth_headers=auth_hint)
        finding = VulnerabilityFinding(
            title=f"SQL Injection (Adaptive Probe - {dbms}) en parámetro '{param.name}'",
            vulnerability_type=VulnerabilityType.SQL_INJECTION,
            cwe_id="CWE-89",
            severity=SeverityLevel.CRITICAL,
            cvss_score=9.8,
            confidence=ConfidenceScore.from_percentage(
                95,
                f"Sonda adaptativa '{safe_payload}' provocó error nativo de {dbms} ('{matched}').",
            ),
            affected=AffectedParameter(
                operation_key=endpoint.operation_key,
                path=endpoint.path,
                method=endpoint.method,
                parameter_name=param.name,
                location=param.location,
            ),
            evidence=VerificationEvidence(
                technique="adaptive_sqli_probe",
                payload=safe_payload,
                detected_dbms=dbms,
                status_code=result.snapshot.status_code,
                reproduction_curl=build_reproduction_curl(prep, redact_auth=True),
                details={"matched_signature": matched},
            ),
            remediation="Implementar sentencias SQL parametrizadas (Prepared Statements).",
        )
        memory.add_finding(finding)
        return ToolExecutionResult(
            observation=f"VULNERABLE (Sonda adaptativa, {dbms}): '{matched}'.",
            vulnerable_found=True,
            probes_sent=1,
        )

    return ToolExecutionResult(
        observation=(
            f"Sonda adaptativa respondió HTTP {result.snapshot.status_code} "
            f"({result.snapshot.body_length} bytes, {result.snapshot.latency_ms}ms) sin error SQL."
        ),
        probes_sent=1,
    )
