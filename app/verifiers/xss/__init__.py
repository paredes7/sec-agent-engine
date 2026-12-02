"""Subpaquete verificador determinista para Cross-Site Scripting (CWE-79)."""

from app.verifiers.xss.context_analyzer import (
    ReflectionAnalysis,
    XssSyntaxContext,
    analyze_reflection_context,
    select_contextual_payloads,
)
from app.verifiers.xss.dom_runner import (
    DomExecutionPort,
    DomExecutionResult,
    PlaywrightDomRunner,
)
from app.verifiers.xss.verifier import CrossSiteScriptingVerifier

__all__ = [
    "CrossSiteScriptingVerifier",
    "DomExecutionPort",
    "DomExecutionResult",
    "PlaywrightDomRunner",
    "ReflectionAnalysis",
    "XssSyntaxContext",
    "analyze_reflection_context",
    "select_contextual_payloads",
]
