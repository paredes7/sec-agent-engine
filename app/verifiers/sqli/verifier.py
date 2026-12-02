"""Orquestador principal del verificador SQL Injection (Fases 1, 2 y 3)."""

from typing import Optional

from app.core import AsyncSecurityHttpClient
from app.models import (
    BaselineMetrics,
    EndpointDefinition,
    ParameterDefinition,
    VerificationOutcome,
)
from app.verifiers.sqli.boolean_differential import run_boolean_differential_check
from app.verifiers.sqli.error_based import run_error_based_check
from app.verifiers.sqli.time_based import run_time_based_check


class SQLInjectionVerifier:
    """Ejecuta en cascada Error-Based -> Boolean Differential -> Time-Based SQLi."""

    def __init__(
        self,
        client: AsyncSecurityHttpClient,
        enable_time_based: bool = True,
        sleep_seconds: float = 4.0,
        tolerance_seconds: float = 0.5,
    ) -> None:
        self._client = client
        self._enable_time_based = enable_time_based
        self._sleep_seconds = sleep_seconds
        self._tolerance_seconds = tolerance_seconds

    async def verify_parameter(
        self,
        endpoint: EndpointDefinition,
        param: ParameterDefinition,
        base_url: str,
        baseline: BaselineMetrics,
        preferred_dbms: Optional[str] = None,
    ) -> VerificationOutcome:
        """Evalúa un parámetro específico y se detiene al confirmar vulnerabilidad."""
        total_probes = 0
        waf_blocked = False

        # Fase 1: Error-Based
        finding, detected_dbms, sent_err, waf_err = await run_error_based_check(
            self._client, endpoint, param, base_url, baseline
        )
        total_probes += sent_err
        waf_blocked = waf_blocked or waf_err
        effective_dbms = detected_dbms or preferred_dbms
        if finding is not None:
            return VerificationOutcome(
                vulnerable=True,
                finding=finding,
                detected_dbms=effective_dbms,
                probes_sent=total_probes,
                waf_blocked=waf_blocked,
                notes="Confirmado mediante análisis Error-Based.",
            )

        # Fase 2: Boolean-Based Differential
        finding, sent_bool, waf_bool = await run_boolean_differential_check(
            self._client, endpoint, param, base_url, baseline
        )
        total_probes += sent_bool
        waf_blocked = waf_blocked or waf_bool
        if finding is not None:
            return VerificationOutcome(
                vulnerable=True,
                finding=finding,
                detected_dbms=effective_dbms,
                probes_sent=total_probes,
                waf_blocked=waf_blocked,
                notes="Confirmado mediante análisis diferencial booleano.",
            )

        # Fase 3: Time-Based Blind (opcional)
        if self._enable_time_based:
            finding, sent_time, waf_time = await run_time_based_check(
                self._client,
                endpoint,
                param,
                base_url,
                baseline,
                preferred_dbms=effective_dbms,
                sleep_seconds=self._sleep_seconds,
                tolerance_seconds=self._tolerance_seconds,
            )
            total_probes += sent_time
            waf_blocked = waf_blocked or waf_time
            if finding is not None:
                return VerificationOutcome(
                    vulnerable=True,
                    finding=finding,
                    detected_dbms=finding.evidence.detected_dbms or effective_dbms,
                    probes_sent=total_probes,
                    waf_blocked=waf_blocked,
                    notes="Confirmado mediante inyección condicional basada en tiempo.",
                )

        return VerificationOutcome(
            vulnerable=False,
            finding=None,
            detected_dbms=effective_dbms,
            probes_sent=total_probes,
            waf_blocked=waf_blocked,
            notes="Sin indicios deterministas de SQL Injection.",
        )
