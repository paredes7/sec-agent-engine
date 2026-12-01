"""Orquestador principal del parser OpenAPI 3.0/3.1 (YAML y JSON)."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from app.models import (
    ApiContextSpec,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    SourceFormat,
)
from app.parsers.dependency_graph import enrich_dependency_graph
from app.parsers.exceptions import ContextParseError
from app.parsers.openapi.parameter_extractor import (
    resolve_parameter_list,
    select_request_body,
)
from app.parsers.openapi.ref_resolver import OpenAPIRefResolver
from app.parsers.openapi.security_extractor import (
    extract_auth_flows,
    extract_security_names,
    resolve_operation_security,
)

_SUPPORTED_METHODS = {m.value.lower() for m in HttpMethod}


def _load_yaml_or_json(raw_content: str) -> Dict[str, Any]:
    """Deserializa de forma segura contenido YAML o JSON en un diccionario."""
    if not raw_content or not raw_content.strip():
        raise ContextParseError("El contenido de la especificación OpenAPI está vacío.")

    try:
        parsed = yaml.safe_load(raw_content)
    except yaml.YAMLError as exc:
        raise ContextParseError(f"Error de sintaxis YAML/JSON en la especificación: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ContextParseError("La especificación OpenAPI debe tener un objeto raíz (mapping).")

    return parsed


def _extract_base_url(document: Dict[str, Any]) -> Optional[str]:
    """Obtiene la URL base del primer servidor declarado en 'servers'."""
    servers = document.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, dict) and isinstance(first.get("url"), str):
            return first["url"]
    return None


class OpenAPIParser:
    """Parser determinista de contratos OpenAPI 3.0/3.1 a ApiContextSpec."""

    def parse_file(self, file_path: str | Path) -> ApiContextSpec:
        """Lee un archivo YAML o JSON desde disco y retorna su ApiContextSpec."""
        path_obj = Path(file_path)
        if not path_obj.is_file():
            raise ContextParseError(f"No se encontró el archivo OpenAPI: '{path_obj}'.")

        try:
            content = path_obj.read_text(encoding="utf-8")
        except OSError as exc:
            raise ContextParseError(f"No se pudo leer '{path_obj}': {exc}") from exc

        return self.parse_content(content)

    def parse_content(self, raw_content: str) -> ApiContextSpec:
        """Parsea una cadena YAML o JSON y retorna su ApiContextSpec."""
        return self.parse_dict(_load_yaml_or_json(raw_content))

    def parse_dict(self, document: Dict[str, Any], build_graph: bool = True) -> ApiContextSpec:
        """Transforma un diccionario OpenAPI cargado en memoria a ApiContextSpec."""
        if not isinstance(document, dict):
            raise ContextParseError("El documento OpenAPI debe ser un diccionario válido.")

        if "openapi" not in document and "swagger" not in document:
            raise ContextParseError(
                "El archivo no declara versión 'openapi' ni 'swagger'; no es un contrato válido."
            )

        paths = document.get("paths")
        if not isinstance(paths, dict):
            raise ContextParseError(
                "La especificación OpenAPI no contiene una sección 'paths' válida."
            )

        resolver = OpenAPIRefResolver(document)
        info = document.get("info") if isinstance(document.get("info"), dict) else {}
        global_security = extract_security_names(document.get("security"))

        endpoints: List[EndpointDefinition] = []
        for raw_path, path_item in paths.items():
            if not isinstance(path_item, dict) or str(raw_path).startswith("x-"):
                continue

            path_params = resolve_parameter_list(path_item.get("parameters", []), resolver)
            for method_key, operation in path_item.items():
                if (
                    str(method_key).lower() not in _SUPPORTED_METHODS
                    or not isinstance(operation, dict)
                ):
                    continue
                endpoints.append(
                    self._build_endpoint(
                        path=str(raw_path),
                        method=str(method_key),
                        operation=operation,
                        path_params=path_params,
                        global_security=global_security,
                        resolver=resolver,
                    )
                )

        spec = ApiContextSpec(
            title=str(info.get("title", "Untitled API")),
            version=str(info.get("version", "1.0.0")),
            base_url=_extract_base_url(document),
            source_format=SourceFormat.OPENAPI,
            auth_flows=extract_auth_flows(document, resolver),
            endpoints=endpoints,
        )
        return enrich_dependency_graph(spec) if build_graph else spec

    def _build_endpoint(
        self,
        path: str,
        method: str,
        operation: Dict[str, Any],
        path_params: List[ParameterDefinition],
        global_security: List[str],
        resolver: OpenAPIRefResolver,
    ) -> EndpointDefinition:
        """Construye una instancia EndpointDefinition unificando parámetros y seguridad."""
        op_params = resolve_parameter_list(operation.get("parameters", []), resolver)

        merged_map: Dict[Tuple[str, ParameterLocation], ParameterDefinition] = {
            (p.name, p.location): p for p in path_params
        }
        for p in op_params:
            merged_map[(p.name, p.location)] = p

        content_type: Optional[str] = None
        body_schema: Optional[Dict[str, Any]] = None
        if "requestBody" in operation:
            resolved_body = resolver.resolve(operation["requestBody"])
            if isinstance(resolved_body, dict):
                content_type, body_schema, body_params = select_request_body(resolved_body)
                for p in body_params:
                    merged_map[(p.name, p.location)] = p

        auth_required, auth_schemes = resolve_operation_security(operation, global_security)
        raw_tags = operation.get("tags")
        tags = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else []

        return EndpointDefinition(
            path=path,
            method=method,
            operation_id=operation.get("operationId"),
            summary=operation.get("summary"),
            description=operation.get("description"),
            tags=tags,
            parameters=list(merged_map.values()),
            content_type=content_type,
            request_body_schema=body_schema,
            auth_required=auth_required,
            auth_schemes=auth_schemes,
        )
