"""Excepciones de dominio para el Módulo 3 (Verificadores y Guardrails)."""


class VerifierModuleError(Exception):
    """Error base en los algoritmos de verificación determinista."""


class GuardrailViolationError(VerifierModuleError):
    """Se lanza cuando un payload viola la política ética no destructiva."""
