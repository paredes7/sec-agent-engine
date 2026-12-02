"""Guardrails éticos ofensivos: impide cargas destructivas o de exfiltración."""

import re
from urllib.parse import unquote

from app.utils import FORBIDDEN_SQL_KEYWORDS, XSS_FORBIDDEN_PATTERNS
from app.verifiers.exceptions import GuardrailViolationError

_SQL_INLINE_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_COMPILED_XSS_FORBIDDEN = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in XSS_FORBIDDEN_PATTERNS
)
_COMPILED_SQL_FORBIDDEN = tuple(
    (
        kw,
        re.compile(rf"\b{re.escape(kw).replace(r'\ ', r'\s+')}\b", re.IGNORECASE),
    )
    for kw in sorted(FORBIDDEN_SQL_KEYWORDS)
)


def _normalize_for_inspection(payload: str) -> str:
    """Decodifica escapes URL y colapsa comentarios inline antes de inspeccionar."""
    decoded = unquote(payload)
    # Permite detectar intentos evasivos como DR/**/OP o U/**/PDATE
    no_comments = _SQL_INLINE_COMMENT_RE.sub("", decoded)
    return no_comments


def validate_sqli_payload(payload: str) -> str:
    """Valida que un payload SQLi sea estrictamente de lectura o medición inofensiva."""
    if not payload:
        return payload

    inspected = _normalize_for_inspection(payload)
    for keyword, pattern in _COMPILED_SQL_FORBIDDEN:
        if pattern.search(inspected):
            raise GuardrailViolationError(
                f"Payload SQLi bloqueado por guardrail ético: contiene instrucción prohibida '{keyword}'."
            )

    return payload


def validate_xss_payload(payload: str) -> str:
    """Valida que un payload XSS no exfiltre datos ni cargue scripts remotos."""
    if not payload:
        return payload

    decoded = unquote(payload)
    for pattern in _COMPILED_XSS_FORBIDDEN:
        if pattern.search(decoded):
            raise GuardrailViolationError(
                f"Payload XSS bloqueado por guardrail ético: coincide con patrón prohibido '{pattern.pattern}'."
            )

    return payload
