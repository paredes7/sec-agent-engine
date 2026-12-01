"""Extractor de parámetros HTTP y esquemas de requestBody desde OpenAPI."""

from typing import Any, Dict, List, Optional, Tuple

from app.models import ParameterDefinition, ParameterLocation
from app.parsers.openapi.ref_resolver import OpenAPIRefResolver

_PREFERRED_MEDIA_TYPES = (
    "application/json",
    "application/x-www-form-urlencoded",
    "multipart/form-data",
)
_MAX_BODY_DEPTH = 4
_NON_BODY_LOCATIONS = {
    loc.value for loc in ParameterLocation if loc != ParameterLocation.BODY
}


def build_parameter_from_openapi(raw_param: Dict[str, Any]) -> Optional[ParameterDefinition]:
    """Convierte un objeto parameter de OpenAPI en ParameterDefinition."""
    name = raw_param.get("name")
    raw_in = str(raw_param.get("in", "")).lower()
    if not name or raw_in not in _NON_BODY_LOCATIONS:
        return None

    schema = raw_param.get("schema")
    if not isinstance(schema, dict):
        schema = {}

    example = (
        raw_param.get("example")
        if raw_param.get("example") is not None
        else schema.get("example")
    )
    enum_raw = schema.get("enum")

    return ParameterDefinition(
        name=str(name),
        location=ParameterLocation(raw_in),
        data_type=str(schema.get("type", "string")),
        data_format=schema.get("format"),
        required=bool(raw_param.get("required", False)) or raw_in == "path",
        description=raw_param.get("description") or schema.get("description"),
        default_value=schema.get("default"),
        example=example,
        enum_values=list(enum_raw) if isinstance(enum_raw, list) else [],
    )


def resolve_parameter_list(
    raw_params: Any, resolver: OpenAPIRefResolver
) -> List[ParameterDefinition]:
    """Resuelve referencias y convierte una lista de parámetros OpenAPI."""
    if not isinstance(raw_params, list):
        return []
    params: List[ParameterDefinition] = []
    for item in raw_params:
        resolved = resolver.resolve(item)
        if not isinstance(resolved, dict):
            continue
        param = build_parameter_from_openapi(resolved)
        if param is not None:
            params.append(param)
    return params


def extract_body_parameters(
    schema: Dict[str, Any],
    prefix: str = "",
    depth: int = 0,
) -> List[ParameterDefinition]:
    """Extrae campos inyectables desde un JSON Schema de requestBody."""
    if not isinstance(schema, dict) or depth > _MAX_BODY_DEPTH or "x-circular-ref" in schema:
        return []

    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []

    raw_required = schema.get("required")
    required_fields = set(raw_required) if isinstance(raw_required, list) else set()
    extracted: List[ParameterDefinition] = []

    for prop_name, prop_schema in properties.items():
        if not isinstance(prop_schema, dict):
            continue

        full_name = f"{prefix}.{prop_name}" if prefix else str(prop_name)
        prop_type = str(prop_schema.get("type", "string")).lower()

        if prop_type == "object" and isinstance(prop_schema.get("properties"), dict):
            extracted.extend(
                extract_body_parameters(prop_schema, prefix=full_name, depth=depth + 1)
            )
            continue

        enum_raw = prop_schema.get("enum")
        extracted.append(
            ParameterDefinition(
                name=full_name,
                location=ParameterLocation.BODY,
                data_type=prop_type,
                data_format=prop_schema.get("format"),
                required=prop_name in required_fields,
                description=prop_schema.get("description"),
                default_value=prop_schema.get("default"),
                example=prop_schema.get("example"),
                enum_values=list(enum_raw) if isinstance(enum_raw, list) else [],
            )
        )

    return extracted


def select_request_body(
    raw_body: Dict[str, Any],
) -> Tuple[Optional[str], Optional[Dict[str, Any]], List[ParameterDefinition]]:
    """Selecciona el media type prioritario del requestBody y extrae su esquema y parámetros."""
    content = raw_body.get("content")
    if not isinstance(content, dict) or not content:
        return None, None, []

    chosen_type = next(
        (mt for mt in _PREFERRED_MEDIA_TYPES if mt in content),
        next(iter(content.keys())),
    )
    media_obj = content.get(chosen_type)
    if not isinstance(media_obj, dict):
        return chosen_type, None, []

    schema = media_obj.get("schema")
    if not isinstance(schema, dict):
        return chosen_type, None, []

    return chosen_type, schema, extract_body_parameters(schema)
