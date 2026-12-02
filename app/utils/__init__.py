"""Utilidades y diccionarios compartidos de sec-agent-engine."""

from app.utils.dictionaries import MARKDOWN_COLUMN_ALIASES
from app.utils.sqli_signatures import (
    FORBIDDEN_SQL_KEYWORDS,
    SQLI_ERROR_PROBES_NUMERIC,
    SQLI_ERROR_PROBES_STRING,
    SQL_ERROR_PATTERNS,
)
from app.utils.waf_signatures import WAF_BODY_SIGNATURES, WAF_HEADER_SIGNATURES
from app.utils.xss_patterns import (
    XSS_CANARY_PREFIX,
    XSS_CHAR_PROBE_SUFFIX,
    XSS_CONTEXT_PAYLOADS,
    XSS_FORBIDDEN_PATTERNS,
)

__all__ = [
    "FORBIDDEN_SQL_KEYWORDS",
    "MARKDOWN_COLUMN_ALIASES",
    "SQLI_ERROR_PROBES_NUMERIC",
    "SQLI_ERROR_PROBES_STRING",
    "SQL_ERROR_PATTERNS",
    "WAF_BODY_SIGNATURES",
    "WAF_HEADER_SIGNATURES",
    "XSS_CANARY_PREFIX",
    "XSS_CHAR_PROBE_SUFFIX",
    "XSS_CONTEXT_PAYLOADS",
    "XSS_FORBIDDEN_PATTERNS",
]
