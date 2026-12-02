"""Orquestador verificador de Cross-Site Scripting (Reflected y Stored XSS)."""

from typing import Dict, Optional
from urllib.parse import urlencode
from uuid import uuid4

from app.core import (
    AsyncSecurityHttpClient,
    PreparedHttpRequest,
    build_benign_param_values,
    build_http_request,
)
from app.models import (
    AffectedParameter,
    BaselineMetrics,
    ConfidenceScore,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    SeverityLevel,
    VerificationEvidence,
    VerificationOutcome,
    VulnerabilityFinding,
    VulnerabilityType,
)
from app.utils import XSS_CANARY_PREFIX, XSS_CHAR_PROBE_SUFFIX
from app.verifiers.curl_builder import build_reproduction_curl
from app.verifiers.guardrails import validate_xss_payload
from app.verifiers.xss.context_analyzer import (
    analyze_reflection_context,
    select_contextual_payloads,
)
from app.verifiers.xss.dom_runner import DomExecutionPort


def _build_full_url(prepared: PreparedHttpRequest) -> str:
    """Construye la URL completa incluyendo parámetros query para Playwright."""
    if not prepared.query_params:
        return prepared.url
    sep = "&" if "?" in prepared.url else "?"
    return f"{prepared.url}{sep}{urlencode(prepared.query_params, doseq=True)}"


class CrossSiteScriptingVerifier:
    """Verifica Reflected XSS y Stored XSS combinando análisis contextual y DOM real."""

    def __init__(
        self,
        client: AsyncSecurityHttpClient,
        dom_runner: Optional[DomExecutionPort] = None,
    ) -> None:
        self._client = client
        self._dom_runner = dom_runner

    async def verify_parameter(
        self,
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        base_url: str,
        baseline: BaselineMetrics,
        sink_endpoints: Optional[Dict[str, EndpointDefinition]] = None,
    ) -> VerificationOutcome:
        """Evalúa un parámetro frente a Reflected XSS y Stored XSS (si hay sink_targets)."""
        if param.data_type in {"integer", "number", "boolean"}:
            return VerificationOutcome(
                vulnerable=False,
                probes_sent=0,
                notes=f"Parámetro '{param.name}' de tipo '{param.data_type}' omitido para XSS textual.",
            )

        token_id = uuid4().hex[:8]
        canary = f"{XSS_CANARY_PREFIX}{token_id}"
        probe_payload = validate_xss_payload(f"{canary}{XSS_CHAR_PROBE_SUFFIX}")

        values = build_benign_param_values(endpoint, overrides={param.name: probe_payload})
        probe_result = await self._client.send_endpoint(endpoint, base_url, param_values=values)
        probes_sent = 1
        waf_blocked = probe_result.waf_status.detected

        analysis = analyze_reflection_context(
            probe_body=probe_result.snapshot.body_text,
            content_type=probe_result.snapshot.content_type,
            canary=canary,
            nosniff_enabled=baseline.nosniff_enabled,
        )

        # 1. Flujo Reflected XSS si hubo reflexión explotable inmediata
        if analysis.reflected and analysis.is_potentially_exploitable and analysis.context is not None:
            payloads = select_contextual_payloads(analysis.context, canary)
            for payload in payloads:
                safe_payload = validate_xss_payload(payload)
                p_values = build_benign_param_values(endpoint, overrides={param.name: safe_payload})
                exec_result = await self._client.send_endpoint(endpoint, base_url, param_values=p_values)
                probes_sent += 1
                waf_blocked = waf_blocked or exec_result.waf_status.detected

                auth_hint = {"Authorization": "<REDACTED>"} if endpoint.auth_required else None
                prepared = build_http_request(endpoint, base_url, param_values=p_values, auth_headers=auth_hint)
                curl_cmd = build_reproduction_curl(prepared, redact_auth=True)

                if self._dom_runner is not None and endpoint.method == HttpMethod.GET:
                    dom_res = await self._dom_runner.verify_url(
                        url=_build_full_url(prepared),
                        token=canary,
                        headers=prepared.headers or None,
                    )
                    if dom_res.csp_blocked and not dom_res.executed:
                        return VerificationOutcome(
                            vulnerable=False,
                            probes_sent=probes_sent,
                            waf_blocked=waf_blocked,
                            notes="Payload reflejado pero bloqueado por Content-Security-Policy (CSP) en DOM.",
                        )
                    if dom_res.executed:
                        finding = self._create_finding(
                            vuln_type=VulnerabilityType.XSS_REFLECTED,
                            endpoint=endpoint,
                            param=param,
                            payload=safe_payload,
                            technique="playwright_dom",
                            score=100,
                            justification=f"Ejecución real verificada en navegador: {dom_res.evidence}",
                            status_code=exec_result.snapshot.status_code,
                            curl_cmd=curl_cmd,
                            details={"context": analysis.context.value, "dom_evidence": dom_res.evidence},
                        )
                        return VerificationOutcome(
                            vulnerable=True,
                            finding=finding,
                            probes_sent=probes_sent,
                            waf_blocked=waf_blocked,
                            notes="Reflected XSS confirmado al 100% en navegador DOM.",
                        )
                elif safe_payload in exec_result.snapshot.body_text:
                    finding = self._create_finding(
                        vuln_type=VulnerabilityType.XSS_REFLECTED,
                        endpoint=endpoint,
                        param=param,
                        payload=safe_payload,
                        technique="canary_reflection",
                        score=85,
                        justification=(
                            f"Payload reflejado sin escapar en contexto '{analysis.context.value}' "
                            f"(sin validación headless activa)."
                        ),
                        status_code=exec_result.snapshot.status_code,
                        curl_cmd=curl_cmd,
                        details={"context": analysis.context.value, "surviving_chars": analysis.surviving_chars},
                    )
                    return VerificationOutcome(
                        vulnerable=True,
                        finding=finding,
                        probes_sent=probes_sent,
                        waf_blocked=waf_blocked,
                        notes="Reflected XSS detectado por análisis contextual.",
                    )

        # 2. Flujo Stored XSS si el endpoint escribe datos que se leen en stored_sink_targets
        if endpoint.stored_sink_targets and sink_endpoints:
            stored_outcome = await self._check_stored_xss(
                endpoint=endpoint,
                param=param,
                base_url=base_url,
                sink_endpoints=sink_endpoints,
                token=canary,
                probes_sent=probes_sent,
                waf_blocked=waf_blocked,
            )
            if stored_outcome is not None:
                return stored_outcome

        return VerificationOutcome(
            vulnerable=False,
            probes_sent=probes_sent,
            waf_blocked=waf_blocked,
            notes=analysis.reason,
        )

    async def _check_stored_xss(
        self,
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        base_url: str,
        sink_endpoints: Dict[str, EndpointDefinition],
        token: str,
        probes_sent: int,
        waf_blocked: bool,
    ) -> Optional[VerificationOutcome]:
        """Inyecta un vector benigno en ruta de escritura y verifica su persistencia en rutas GET."""
        stored_payload = validate_xss_payload(f"<img src=x onerror=\"alert('{token}')\">")
        p_values = build_benign_param_values(endpoint, overrides={param.name: stored_payload})
        write_res = await self._client.send_endpoint(endpoint, base_url, param_values=p_values)
        probes_sent += 1
        waf_blocked = waf_blocked or write_res.waf_status.detected

        auth_hint = {"Authorization": "<REDACTED>"} if endpoint.auth_required else None
        write_prep = build_http_request(endpoint, base_url, param_values=p_values, auth_headers=auth_hint)
        write_curl = build_reproduction_curl(write_prep, redact_auth=True)

        for sink_key in endpoint.stored_sink_targets:
            sink_ep = sink_endpoints.get(sink_key)
            if sink_ep is None:
                continue
            sink_values = build_benign_param_values(sink_ep)
            read_res = await self._client.send_endpoint(sink_ep, base_url, param_values=sink_values)
            probes_sent += 1

            if stored_payload not in read_res.snapshot.body_text:
                continue

            if self._dom_runner is not None and sink_ep.method == HttpMethod.GET:
                sink_prep = build_http_request(sink_ep, base_url, param_values=sink_values)
                dom_res = await self._dom_runner.verify_url(_build_full_url(sink_prep), token=token)
                if dom_res.executed:
                    finding = self._create_finding(
                        vuln_type=VulnerabilityType.XSS_STORED,
                        endpoint=endpoint,
                        param=param,
                        payload=stored_payload,
                        technique="stored_playwright_dom",
                        score=100,
                        justification=f"Stored XSS persistido desde '{endpoint.operation_key}' y ejecutado en '{sink_key}'.",
                        status_code=read_res.snapshot.status_code,
                        curl_cmd=write_curl,
                        details={"sink_endpoint": sink_key, "dom_evidence": dom_res.evidence},
                    )
                    return VerificationOutcome(
                        vulnerable=True,
                        finding=finding,
                        probes_sent=probes_sent,
                        waf_blocked=waf_blocked,
                        notes=f"Stored XSS confirmado al 100% en '{sink_key}'.",
                    )
            else:
                finding = self._create_finding(
                    vuln_type=VulnerabilityType.XSS_STORED,
                    endpoint=endpoint,
                    param=param,
                    payload=stored_payload,
                    technique="stored_reflection",
                    score=85,
                    justification=f"Payload almacenado desde '{endpoint.operation_key}' y renderizado sin escapar en '{sink_key}'.",
                    status_code=read_res.snapshot.status_code,
                    curl_cmd=write_curl,
                    details={"sink_endpoint": sink_key},
                )
                return VerificationOutcome(
                    vulnerable=True,
                    finding=finding,
                    probes_sent=probes_sent,
                    waf_blocked=waf_blocked,
                    notes=f"Stored XSS detectado en '{sink_key}'.",
                )

        return None

    def _create_finding(
        self,
        vuln_type: VulnerabilityType,
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        payload: str,
        technique: str,
        score: int,
        justification: str,
        status_code: int,
        curl_cmd: str,
        details: Dict[str, object],
    ) -> VulnerabilityFinding:
        """Construye un VulnerabilityFinding normalizado para XSS (CWE-79)."""
        is_stored = vuln_type == VulnerabilityType.XSS_STORED
        return VulnerabilityFinding(
            title=f"{vuln_type.value} en parámetro '{param.name}'",
            vulnerability_type=vuln_type,
            cwe_id="CWE-79",
            severity=SeverityLevel.HIGH if is_stored else SeverityLevel.MEDIUM,
            cvss_score=7.5 if is_stored else 6.1,
            confidence=ConfidenceScore.from_percentage(score, justification),
            affected=AffectedParameter(
                operation_key=endpoint.operation_key,
                path=endpoint.path,
                method=endpoint.method,
                parameter_name=param.name,
                location=param.location,
            ),
            evidence=VerificationEvidence(
                technique=technique,
                payload=payload,
                status_code=status_code,
                reproduction_curl=curl_cmd,
                details=details,
            ),
            remediation="Aplicar codificación de salida dependiente del contexto (Output Encoding) y política CSP restrictiva.",
        )
