"""Excepciones de dominio para el Módulo 2 (Motor HTTP y Línea Base)."""


class CoreModuleError(Exception):
    """Error base en la capa de transporte y calibración HTTP."""


class RequestBuildError(CoreModuleError):
    """Error al construir una petición HTTP válida desde un EndpointDefinition."""


class HttpTransportError(CoreModuleError):
    """Error irrecuperable de red, timeout o conexión con el servidor objetivo."""
