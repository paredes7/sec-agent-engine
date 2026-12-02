"""Módulo 3: Verificadores deterministas (SQLi, XSS) y guardrails éticos."""

from app.verifiers.curl_builder import build_reproduction_curl
from app.verifiers.exceptions import GuardrailViolationError, VerifierModuleError
from app.verifiers.guardrails import validate_sqli_payload, validate_xss_payload
from app.verifiers.sqli import SQLInjectionVerifier
from app.verifiers.xss import CrossSiteScriptingVerifier, PlaywrightDomRunner

__all__ = [
    "CrossSiteScriptingVerifier",
    "GuardrailViolationError",
    "PlaywrightDomRunner",
    "SQLInjectionVerifier",
    "VerifierModuleError",
    "build_reproduction_curl",
    "validate_sqli_payload",
    "validate_xss_payload",
]
