"""Excepciones de dominio para el Módulo 1 (Parsers de Contexto)."""


class ContextParseError(Exception):
    """Error base al leer, validar o interpretar una especificación de API."""


class RefResolutionError(ContextParseError):
    """Error al resolver un puntero '$ref' dentro de un documento OpenAPI."""
