"""Extractor de esquemas y requisitos de seguridad desde documentos OpenAPI."""

from typing import Any, Dict, List, Optional, Tuple

from app.models import AuthDependency, AuthType, ParameterLocation
from app.parsers.openapi.ref_resolver import OpenAPIRefResolver


def extract_security_names(security_list: Any) -> List[str]:
    """Extrae los nombres de esquemas desde una lista 'security' de OpenAPI."""
    if not isinstance(security_list, list):
        return []
    names: List[str] = []
    for item in security_list:
        if isinstance(item, dict):
            for scheme_name in item.keys():
                if scheme_name not in names:
                    names.append(scheme_name)
    return names


def map_security_scheme(
    scheme_name: str, raw_scheme: Dict[str, Any]
) -> Optional[AuthDependency]:
    """Convierte un securityScheme de OpenAPI en un objeto AuthDependency."""
    scheme_type = str(raw_scheme.get("type", "")).lower()

    if scheme_type == "http":
        http_scheme = str(raw_scheme.get("scheme", "")).lower()
        if http_scheme == "bearer":
            return AuthDependency(
                scheme_name=scheme_name,
                auth_type=AuthType.BEARER,
                header_or_param_name="Authorization",
                location=ParameterLocation.HEADER,
                token_prefix="Bearer",
            )
        if http_scheme == "basic":
            return AuthDependency(
                scheme_name=scheme_name,
                auth_type=AuthType.BASIC,
                header_or_param_name="Authorization",
                location=ParameterLocation.HEADER,
                token_prefix="Basic",
            )

    if scheme_type == "apikey":
        raw_in = str(raw_scheme.get("in", "header")).lower()
        location_map = {
            "header": ParameterLocation.HEADER,
            "query": ParameterLocation.QUERY,
            "cookie": ParameterLocation.COOKIE,
        }
        location = location_map.get(raw_in, ParameterLocation.HEADER)
        auth_type = AuthType.COOKIE if location == ParameterLocation.COOKIE else AuthType.API_KEY
        return AuthDependency(
            scheme_name=scheme_name,
            auth_type=auth_type,
            header_or_param_name=str(raw_scheme.get("name", "X-API-Key")),
            location=location,
            token_prefix=None,
        )

    if scheme_type == "oauth2":
        return AuthDependency(
            scheme_name=scheme_name,
            auth_type=AuthType.OAUTH2,
            header_or_param_name="Authorization",
            location=ParameterLocation.HEADER,
            token_prefix="Bearer",
        )

    return None


def extract_auth_flows(
    document: Dict[str, Any], resolver: OpenAPIRefResolver
) -> List[AuthDependency]:
    """Extrae los esquemas definidos en components.securitySchemes."""
    components = document.get("components")
    if not isinstance(components, dict):
        return []

    raw_schemes = components.get("securitySchemes")
    if not isinstance(raw_schemes, dict):
        return []

    flows: List[AuthDependency] = []
    for scheme_name, scheme_body in raw_schemes.items():
        resolved = resolver.resolve(scheme_body)
        if not isinstance(resolved, dict):
            continue
        auth_dep = map_security_scheme(str(scheme_name), resolved)
        if auth_dep is not None:
            flows.append(auth_dep)
    return flows


def resolve_operation_security(
    operation: Dict[str, Any], global_security: List[str]
) -> Tuple[bool, List[str]]:
    """Determina si una operación exige autenticación y qué esquemas aplican."""
    if "security" in operation:
        schemes = extract_security_names(operation["security"])
        return len(schemes) > 0, schemes

    schemes = list(global_security)
    return len(schemes) > 0, schemes
