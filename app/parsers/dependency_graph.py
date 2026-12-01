"""Constructor del grafo de dependencias, flujos de sesión, Stored XSS y orden topológico."""

import re
from collections import defaultdict, deque
from typing import Dict, List, Optional, Set, Tuple

from app.models import (
    ApiContextSpec,
    DependencyEdge,
    EndpointDefinition,
    HttpMethod,
)

_AUTH_PATH_HINTS = ("/login", "/signin", "/auth/token", "/oauth/token", "/authenticate", "/session")
_PATH_PARAM_RE = re.compile(r"/\{[^}]+\}")


def _is_login_endpoint(endpoint: EndpointDefinition) -> bool:
    """Determina heurísticamente si un endpoint corresponde a inicio de sesión o emisión de tokens."""
    if endpoint.method != HttpMethod.POST:
        return False
    lower_path = endpoint.path.lower()
    return any(hint in lower_path for hint in _AUTH_PATH_HINTS)


def _collection_base_path(path: str) -> str:
    """Obtiene la ruta base de colección eliminando segmentos parametrizados '{id}'."""
    stripped = _PATH_PARAM_RE.sub("", path).rstrip("/")
    return stripped or "/"


def _has_path_parameter(path: str) -> bool:
    """Indica si una ruta contiene al menos un segmento variable '{...}'."""
    return bool(_PATH_PARAM_RE.search(path))


def _has_string_input(endpoint: EndpointDefinition) -> bool:
    """Verifica si el endpoint acepta al menos un parámetro de texto potencialmente renderizable."""
    return any(param.data_type == "string" for param in endpoint.parameters)


def _add_unique_edge(
    edges: List[DependencyEdge],
    seen: Set[Tuple[str, str, str]],
    source_op: str,
    target_op: str,
    reason: str,
) -> None:
    """Inserta una arista dirigida evitando duplicados."""
    key = (source_op, target_op, reason)
    if key not in seen and source_op != target_op:
        seen.add(key)
        edges.append(
            DependencyEdge(
                source_operation=source_op,
                target_operation=target_op,
                reason=reason,
            )
        )


def _link_auth_dependencies(
    spec: ApiContextSpec,
    edges: List[DependencyEdge],
    seen_edges: Set[Tuple[str, str, str]],
) -> None:
    """Vincula endpoints protegidos con el endpoint de login detectado."""
    login_endpoints = [ep for ep in spec.endpoints if _is_login_endpoint(ep)]
    primary_login: Optional[EndpointDefinition] = login_endpoints[0] if login_endpoints else None

    if primary_login is None:
        return

    credential_fields = [p.name for p in primary_login.parameters]
    for auth_flow in spec.auth_flows:
        if not auth_flow.token_endpoint:
            auth_flow.token_endpoint = primary_login.operation_key
        if not auth_flow.credential_fields and credential_fields:
            auth_flow.credential_fields = credential_fields

    login_key = primary_login.operation_key
    for endpoint in spec.endpoints:
        if endpoint.auth_required and endpoint.operation_key != login_key:
            if login_key not in endpoint.depends_on:
                endpoint.depends_on.append(login_key)
            _add_unique_edge(edges, seen_edges, login_key, endpoint.operation_key, "auth_session")


def _link_resource_dependencies(
    spec: ApiContextSpec,
    edges: List[DependencyEdge],
    seen_edges: Set[Tuple[str, str, str]],
) -> None:
    """Vincula rutas con '{id}' hacia el endpoint POST creador de su colección base."""
    creators_by_collection: Dict[str, EndpointDefinition] = {}
    for ep in spec.endpoints:
        if ep.method == HttpMethod.POST and not _is_login_endpoint(ep) and not _has_path_parameter(ep.path):
            creators_by_collection.setdefault(_collection_base_path(ep.path), ep)

    for endpoint in spec.endpoints:
        if not _has_path_parameter(endpoint.path):
            continue
        base_collection = _collection_base_path(endpoint.path)
        creator = creators_by_collection.get(base_collection)
        if creator is None:
            continue

        creator_key = creator.operation_key
        if creator_key not in endpoint.depends_on:
            endpoint.depends_on.append(creator_key)
        _add_unique_edge(edges, seen_edges, creator_key, endpoint.operation_key, "resource_creation")


def _link_stored_xss_targets(
    spec: ApiContextSpec,
    edges: List[DependencyEdge],
    seen_edges: Set[Tuple[str, str, str]],
) -> None:
    """Conecta operaciones de escritura con texto hacia endpoints GET del mismo recurso."""
    gets_by_collection: Dict[str, List[EndpointDefinition]] = defaultdict(list)
    for ep in spec.endpoints:
        if ep.method == HttpMethod.GET:
            gets_by_collection[_collection_base_path(ep.path)].append(ep)

    write_methods = {HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH}
    for endpoint in spec.endpoints:
        if endpoint.method not in write_methods or _is_login_endpoint(endpoint):
            continue
        if not _has_string_input(endpoint):
            continue

        base_collection = _collection_base_path(endpoint.path)
        for reader in gets_by_collection.get(base_collection, []):
            reader_key = reader.operation_key
            if reader_key not in endpoint.stored_sink_targets:
                endpoint.stored_sink_targets.append(reader_key)
            _add_unique_edge(
                edges, seen_edges, endpoint.operation_key, reader_key, "stored_xss_sink"
            )


def _topological_sort_endpoints(endpoints: List[EndpointDefinition]) -> List[EndpointDefinition]:
    """Ordena los endpoints respetando 'depends_on' y preservando el orden original en empates."""
    by_key: Dict[str, EndpointDefinition] = {ep.operation_key: ep for ep in endpoints}
    in_degree: Dict[str, int] = {ep.operation_key: 0 for ep in endpoints}
    dependents: Dict[str, List[str]] = defaultdict(list)

    for ep in endpoints:
        for dep_key in ep.depends_on:
            if dep_key in by_key and dep_key != ep.operation_key:
                dependents[dep_key].append(ep.operation_key)
                in_degree[ep.operation_key] += 1

    queue: deque[str] = deque(
        ep.operation_key for ep in endpoints if in_degree[ep.operation_key] == 0
    )
    ordered_keys: List[str] = []

    while queue:
        current_key = queue.popleft()
        ordered_keys.append(current_key)
        for next_key in dependents[current_key]:
            in_degree[next_key] -= 1
            if in_degree[next_key] == 0:
                queue.append(next_key)

    # Respaldo ante ciclos eventuales manteniendo orden determinista
    if len(ordered_keys) < len(endpoints):
        seen_set = set(ordered_keys)
        for ep in endpoints:
            if ep.operation_key not in seen_set:
                ordered_keys.append(ep.operation_key)

    return [by_key[key] for key in ordered_keys]


def enrich_dependency_graph(spec: ApiContextSpec) -> ApiContextSpec:
    """Enriquece un ApiContextSpec con aristas de estado y ordenamiento topológico."""
    edges: List[DependencyEdge] = list(spec.dependency_edges)
    seen_edges: Set[Tuple[str, str, str]] = {
        (edge.source_operation, edge.target_operation, edge.reason) for edge in edges
    }

    _link_auth_dependencies(spec, edges, seen_edges)
    _link_resource_dependencies(spec, edges, seen_edges)
    _link_stored_xss_targets(spec, edges, seen_edges)

    ordered_endpoints = _topological_sort_endpoints(spec.endpoints)

    return spec.model_copy(
        update={
            "endpoints": ordered_endpoints,
            "dependency_edges": edges,
        }
    )
