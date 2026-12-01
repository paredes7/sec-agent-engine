"""Enumeraciones transversales compartidas entre los modelos del motor."""

from enum import Enum


class HttpMethod(str, Enum):
    """Métodos HTTP soportados para auditoría de endpoints."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ParameterLocation(str, Enum):
    """Ubicación física de un parámetro dentro de una petición HTTP."""

    QUERY = "query"
    PATH = "path"
    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"


class AuthType(str, Enum):
    """Mecanismos de autenticación reconocidos en contratos de API."""

    BEARER = "bearer"
    API_KEY = "apiKey"
    BASIC = "basic"
    COOKIE = "cookie"
    OAUTH2 = "oauth2"


class SourceFormat(str, Enum):
    """Formato documental origen del contexto analizado."""

    OPENAPI = "openapi"
    MARKDOWN = "markdown"
