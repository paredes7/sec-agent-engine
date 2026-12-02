"""Detector de WAF, Rate Limiting y cálculo de retroceso exponencial con jitter."""

import random
from typing import List, Optional, Tuple

from app.models import HttpResponseSnapshot, WafStatus
from app.utils import WAF_BODY_SIGNATURES, WAF_HEADER_SIGNATURES

_BLOCKING_STATUS_CODES = {403, 406, 429, 503}


def compute_backoff_delay(
    attempt: int,
    base_delay_seconds: float = 0.5,
    max_delay_seconds: float = 15.0,
    retry_after_header: Optional[str] = None,
) -> float:
    """Calcula el retardo adaptativo (Retry-After o exponential backoff + jitter)."""
    if retry_after_header:
        cleaned = retry_after_header.strip()
        if cleaned.isdigit():
            return min(float(cleaned), max_delay_seconds)

    raw_delay = base_delay_seconds * (2 ** max(attempt, 0))
    jitter = random.uniform(0.5, 1.5)
    return round(min(raw_delay * jitter, max_delay_seconds), 3)


def _match_header_signatures(snapshot: HttpResponseSnapshot) -> Tuple[Optional[str], List[str]]:
    """Busca firmas de proveedores WAF en las cabeceras HTTP."""
    detected_vendor: Optional[str] = None
    evidence: List[str] = []

    for header_name, expected_substr, vendor in WAF_HEADER_SIGNATURES:
        val = snapshot.header_value(header_name)
        if val is None:
            continue
        if not expected_substr or expected_substr in val.lower():
            detected_vendor = detected_vendor or vendor
            evidence.append(f"header:{header_name}")

    return detected_vendor, evidence


def _match_body_signatures(body_text: str) -> Tuple[Optional[str], List[str]]:
    """Busca mensajes característicos de bloqueo WAF en el cuerpo de respuesta."""
    if not body_text:
        return None, []
    lower_body = body_text.lower()
    for vendor, patterns in WAF_BODY_SIGNATURES.items():
        for pattern in patterns:
            if pattern in lower_body:
                return vendor, [f"body:{pattern}"]
    return None, []


class WafDetector:
    """Analiza respuestas HTTP para detectar bloqueos WAF y regular la velocidad."""

    def __init__(
        self,
        base_delay_seconds: float = 0.5,
        max_delay_seconds: float = 15.0,
    ) -> None:
        self._base_delay = base_delay_seconds
        self._max_delay = max_delay_seconds

    def inspect(self, snapshot: HttpResponseSnapshot, attempt: int = 0) -> WafStatus:
        """Evalúa una instantánea HTTP y retorna el estado WAF y pausa recomendada."""
        header_vendor, header_evidence = _match_header_signatures(snapshot)
        body_vendor, body_evidence = _match_body_signatures(snapshot.body_text)

        vendor = body_vendor or header_vendor
        evidence = list(header_evidence) + list(body_evidence)

        rate_limited = snapshot.status_code == 429 or (
            snapshot.header_value("x-ratelimit-remaining") == "0"
        )
        if snapshot.status_code == 429:
            evidence.append("status:429")

        is_blocked_status = snapshot.status_code in _BLOCKING_STATUS_CODES
        active_waf_block = bool(body_evidence) or (
            is_blocked_status and (rate_limited or bool(header_evidence))
        )

        delay = 0.0
        if rate_limited or active_waf_block:
            if vendor is None and rate_limited:
                vendor = "Generic Rate-Limit"
            delay = compute_backoff_delay(
                attempt=attempt,
                base_delay_seconds=self._base_delay,
                max_delay_seconds=self._max_delay,
                retry_after_header=snapshot.header_value("retry-after"),
            )

        return WafStatus(
            detected=active_waf_block or rate_limited,
            vendor=vendor,
            rate_limited=rate_limited,
            recommended_delay_seconds=delay,
            evidence=evidence,
        )
