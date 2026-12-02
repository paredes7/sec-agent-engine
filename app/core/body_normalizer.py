"""Normalización de cuerpos HTTP para eliminar ruido dinámico en análisis diferencial."""

import hashlib
import re

_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ISO_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_CSRF_INPUT_RE = re.compile(
    r'(<input[^>]+name=["\'](?:_csrf|csrf_token|__RequestVerificationToken)["\'][^>]+value=["\'])([^"\']+)(["\'])',
    re.IGNORECASE,
)
_WHITESPACE_RUN_RE = re.compile(r"[ \t]+")


def normalize_response_body(body_text: str) -> str:
    """Elimina tokens volátiles (UUIDs, fechas ISO, nonces CSRF) antes de comparar respuestas."""
    if not body_text:
        return ""

    cleaned = _UUID_RE.sub("<UUID>", body_text)
    cleaned = _ISO_TIMESTAMP_RE.sub("<TIMESTAMP>", cleaned)
    cleaned = _CSRF_INPUT_RE.sub(r"\1<NONCE>\3", cleaned)
    cleaned = _WHITESPACE_RUN_RE.sub(" ", cleaned)
    return cleaned.strip()


def compute_body_hash(normalized_body: str) -> str:
    """Calcula el hash SHA-256 del cuerpo ya normalizado."""
    return hashlib.sha256(normalized_body.encode("utf-8")).hexdigest()
