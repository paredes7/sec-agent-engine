"""Patrones de seguridad ética, canarios y plantillas benignas para XSS."""

from typing import Dict, Tuple

XSS_CANARY_PREFIX = "secagnt"
XSS_CHAR_PROBE_SUFFIX = "<>\"'()/:"

# Patrones bloqueados por Guardrails Éticos para evitar exfiltración o carga remota
XSS_FORBIDDEN_PATTERNS: Tuple[str, ...] = (
    r"\bfetch\s*\(",
    r"\bxmlhttprequest\b",
    r"navigator\.sendbeacon",
    r"document\.cookie",
    r"\blocalstorage\b",
    r"\bsessionstorage\b",
    r"<script[^>]+src\s*=",
    r"window\.location\s*=",
    r"document\.location\s*=",
)

# Plantillas de payloads benignos parametrizados por '{token}' según contexto sintáctico
XSS_CONTEXT_PAYLOADS: Dict[str, Tuple[str, ...]] = {
    "html_body": (
        "<img src=x onerror=\"alert('{token}')\">",
        "<svg onload=\"alert('{token}')\">",
    ),
    "html_attr_double": (
        "\" autofocus onfocus=\"alert('{token}')\" x=\"",
        "\" onmouseover=\"alert('{token}')\" x=\"",
    ),
    "html_attr_single": (
        "' autofocus onfocus='alert(\"{token}\")' x='",
    ),
    "js_string_double": (
        "\";alert('{token}');//",
    ),
    "js_string_single": (
        "';alert(\"{token}\");//",
    ),
    "url_href": (
        "javascript:alert('{token}')",
    ),
}
