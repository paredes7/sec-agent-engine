"""Excepciones de dominio para la capa REST (Módulo 5)."""


class ApiModuleError(Exception):
    """Error base en el gestor de trabajos y endpoints REST."""


class ScanNotFoundError(ApiModuleError):
    """El scan_id solicitado no existe en el registro."""


class ScanNotReadyError(ApiModuleError):
    """El reporte aún no está disponible porque el escaneo no ha finalizado con éxito."""
