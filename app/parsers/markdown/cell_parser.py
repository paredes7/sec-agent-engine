"""Intérprete de celdas de parámetros y autenticación en tablas Markdown."""

import re
from typing import List, Optional, Tuple

from app.models import (
    AuthDependency,
    AuthType,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
)

_PATH_PARAM_RE = re.compile(r"\{([^}]+)\}")
_PARAM_DETAIL_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.-]+)\s*(?:\((?P<meta>[^)]+)\))?\s*(?P<star>\*)?$"
)
_TYPE_ALIASES = {
    "int": "integer",
    "bool": "boolean",
    "float": "number",
}
_KNOWN_TYPES = {
    "string",
    "integer",
    "int",
    "number",
    "float",
    "boolean",
    "bool",
    "array",
    "object",
}


def _default_location(method: HttpMethod, name: str, path: str) -> ParameterLocation:
    """Infiere la ubicación HTTP cuando no se especifica explícitamente."""
    if f"{{{name}}}" in path:
        return ParameterLocation.PATH
    if method in {HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH}:
        return ParameterLocation.BODY
    return ParameterLocation.QUERY


def _parse_single_parameter(
    token: str, method: HttpMethod, path: str
) -> Optional[ParameterDefinition]:
    """Interpreta una definición individual de parámetro como 'q (query:string*)'."""
    cleaned = token.strip()
    if not cleaned or cleaned in {"-", "ninguno", "none", "n/a"}:
        return None

    match = _PARAM_DETAIL_RE.match(cleaned)
    if not match:
        return None

    name = match.group("name")
    meta = match.group("meta") or ""
    required = bool(match.group("star")) or f"{{{name}}}" in path
    location = _default_location(method, name, path)
    data_type = "string"

    if meta:
        parts = [p.strip().lower() for p in re.split(r"[:,;]", meta) if p.strip()]
        loc_values = {loc.value for loc in ParameterLocation}
        for part in parts:
            if part.endswith("*"):
                required = True
                part = part[:-1].strip()
            if part in loc_values:
                location = ParameterLocation(part)
            elif part in {"required", "obligatorio", "req"}:
                required = True
            elif part in {"optional", "opcional"}:
                required = False
            elif part in _KNOWN_TYPES:
                data_type = _TYPE_ALIASES.get(part, part)

    return ParameterDefinition(
        name=name,
        location=location,
        data_type=data_type,
        required=required,
    )


def parse_parameters_cell(
    raw_cell: str, method: HttpMethod, path: str
) -> List[ParameterDefinition]:
    """Extrae todos los parámetros declarados en una celda Markdown."""
    normalized_cell = re.sub(r"<br\s*/?>", ",", raw_cell, flags=re.IGNORECASE)
    tokens = [t.strip() for t in re.split(r"[,;]", normalized_cell) if t.strip()]

    params: List[ParameterDefinition] = []
    seen: set[Tuple[str, ParameterLocation]] = set()
    for token in tokens:
        param = _parse_single_parameter(token, method, path)
        if param is not None and (param.name, param.location) not in seen:
            seen.add((param.name, param.location))
            params.append(param)

    for path_var in _PATH_PARAM_RE.findall(path):
        if (path_var, ParameterLocation.PATH) not in seen:
            seen.add((path_var, ParameterLocation.PATH))
            params.append(
                ParameterDefinition(
                    name=path_var,
                    location=ParameterLocation.PATH,
                    data_type="string",
                    required=True,
                )
            )

    return params


def parse_auth_cell(raw_auth: str) -> Tuple[bool, List[str]]:
    """Interpreta si el endpoint requiere autenticación según la celda Markdown."""
    val = raw_auth.strip().lower()
    if not val or val in {"no", "false", "pública", "publica", "public", "-", "none", "ninguna"}:
        return False, []
    if "bearer" in val or "jwt" in val:
        return True, ["BearerAuth"]
    if "apikey" in val or "api_key" in val or "api key" in val:
        return True, ["ApiKeyAuth"]
    if "cookie" in val or "session" in val:
        return True, ["CookieAuth"]
    if val in {"sí", "si", "yes", "true", "privada", "private", "requerida", "required"}:
        return True, ["BearerAuth"]
    return True, [raw_auth.strip()]


def infer_auth_flows(endpoints: List[EndpointDefinition]) -> List[AuthDependency]:
    """Crea AuthDependency para los esquemas referenciados desde las filas Markdown."""
    seen: set[str] = set()
    flows: List[AuthDependency] = []
    for ep in endpoints:
        for scheme in ep.auth_schemes:
            if scheme in seen:
                continue
            seen.add(scheme)
            lower = scheme.lower()
            if "apikey" in lower:
                flows.append(
                    AuthDependency(
                        scheme_name=scheme,
                        auth_type=AuthType.API_KEY,
                        header_or_param_name="X-API-Key",
                        location=ParameterLocation.HEADER,
                        token_prefix=None,
                    )
                )
            elif "cookie" in lower:
                flows.append(
                    AuthDependency(
                        scheme_name=scheme,
                        auth_type=AuthType.COOKIE,
                        header_or_param_name="session",
                        location=ParameterLocation.COOKIE,
                        token_prefix=None,
                    )
                )
            else:
                flows.append(
                    AuthDependency(
                        scheme_name=scheme,
                        auth_type=AuthType.BEARER,
                        header_or_param_name="Authorization",
                        location=ParameterLocation.HEADER,
                        token_prefix="Bearer",
                    )
                )
    return flows
