"""Constructor determinista de peticiones HTTP a partir de EndpointDefinition."""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote

from app.models import EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation
from app.core.exceptions import RequestBuildError

_PATH_VAR_RE = re.compile(r"\{([^}]+)\}")


@dataclass(slots=True)
class PreparedHttpRequest:
    """Representación lista para despachar mediante httpx.AsyncClient."""

    method: HttpMethod
    url: str
    query_params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    json_body: Optional[Dict[str, Any]] = None
    form_body: Optional[Dict[str, Any]] = None


def _assign_nested_field(target: Dict[str, Any], dotted_key: str, value: Any) -> None:
    """Reconstruye objetos JSON anidados desde claves con notación de punto ('a.b')."""
    parts = dotted_key.split(".")
    cursor = target
    for segment in parts[:-1]:
        existing = cursor.get(segment)
        if not isinstance(existing, dict):
            existing = {}
            cursor[segment] = existing
        cursor = existing
    cursor[parts[-1]] = value


def _resolve_param_value(
    param: ParameterDefinition, provided_values: Dict[str, Any]
) -> Tuple[bool, Any]:
    """Obtiene el valor explícito, de ejemplo o por defecto de un parámetro."""
    if param.name in provided_values:
        return True, provided_values[param.name]
    if param.example is not None:
        return True, param.example
    if param.default_value is not None:
        return True, param.default_value
    return False, None


def _render_path(
    raw_path: str,
    path_params: list[ParameterDefinition],
    provided_values: Dict[str, Any],
) -> str:
    """Sustituye variables '{id}' en la ruta codificando valores de forma segura."""
    param_index = {p.name: p for p in path_params}

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        if var_name in provided_values:
            return quote(str(provided_values[var_name]), safe="")
        if var_name in param_index:
            found, val = _resolve_param_value(param_index[var_name], provided_values)
            if found:
                return quote(str(val), safe="")
        raise RequestBuildError(
            f"Falta el valor obligatorio del parámetro de ruta '{{{var_name}}}' en '{raw_path}'."
        )

    return _PATH_VAR_RE.sub(_replace, raw_path)


def build_http_request(
    endpoint: EndpointDefinition,
    base_url: str,
    param_values: Optional[Dict[str, Any]] = None,
    auth_headers: Optional[Dict[str, str]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> PreparedHttpRequest:
    """Transforma un EndpointDefinition y valores de entrada en PreparedHttpRequest."""
    cleaned_base = (base_url or "").strip().rstrip("/")
    if not cleaned_base:
        raise RequestBuildError(
            f"Se requiere 'base_url' válida para construir la petición '{endpoint.operation_key}'."
        )

    values = dict(param_values or {})
    path_params = endpoint.get_parameters_by_location(ParameterLocation.PATH)
    resolved_path = _render_path(endpoint.path, path_params, values)
    full_url = f"{cleaned_base}{resolved_path}"

    query_params: Dict[str, Any] = {}
    headers: Dict[str, str] = dict(auth_headers or {})
    cookies: Dict[str, str] = {}
    body_fields: Dict[str, Any] = {}

    for param in endpoint.parameters:
        if param.location == ParameterLocation.PATH:
            continue
        found, val = _resolve_param_value(param, values)
        if not found:
            continue

        if param.location == ParameterLocation.QUERY:
            query_params[param.name] = val
        elif param.location == ParameterLocation.HEADER:
            headers[param.name] = str(val)
        elif param.location == ParameterLocation.COOKIE:
            cookies[param.name] = str(val)
        elif param.location == ParameterLocation.BODY:
            body_fields[param.name] = val

    if extra_headers:
        headers.update(extra_headers)

    json_body: Optional[Dict[str, Any]] = None
    form_body: Optional[Dict[str, Any]] = None
    if body_fields:
        ct = (endpoint.content_type or "application/json").lower()
        if "x-www-form-urlencoded" in ct or "multipart/form-data" in ct:
            form_body = body_fields
        else:
            nested: Dict[str, Any] = {}
            for key, val in body_fields.items():
                _assign_nested_field(nested, key, val)
            json_body = nested

    return PreparedHttpRequest(
        method=endpoint.method,
        url=full_url,
        query_params=query_params,
        headers=headers,
        cookies=cookies,
        json_body=json_body,
        form_body=form_body,
    )
