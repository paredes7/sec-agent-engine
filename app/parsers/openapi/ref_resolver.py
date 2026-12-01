"""Resolvedor recursivo de referencias '$ref' y composición 'allOf' para OpenAPI."""

from copy import deepcopy
from typing import Any, Dict, FrozenSet, List

from app.parsers.exceptions import RefResolutionError


def _decode_pointer_segment(segment: str) -> str:
    """Decodifica caracteres escapados de JSON Pointer según RFC 6901."""
    return segment.replace("~1", "/").replace("~0", "~")


def _lookup_json_pointer(root: Dict[str, Any], ref: str) -> Any:
    """Navega el documento raíz siguiendo un puntero JSON interno (ej. '#/components/schemas/User')."""
    if not ref.startswith("#/"):
        raise RefResolutionError(
            f"Referencia '$ref' no soportada o inválida: '{ref}'. Solo se admiten punteros internos ('#/')."
        )

    current: Any = root
    for raw_segment in ref[2:].split("/"):
        segment = _decode_pointer_segment(raw_segment)
        if isinstance(current, dict) and segment in current:
            current = current[segment]
            continue
        if isinstance(current, list) and segment.isdigit():
            idx = int(segment)
            if 0 <= idx < len(current):
                current = current[idx]
                continue
        raise RefResolutionError(f"El puntero '$ref' apunta a una ruta inexistente: '{ref}'.")

    return deepcopy(current)


class OpenAPIRefResolver:
    """Expande referencias '$ref' internas y bloques 'allOf' protegiendo contra ciclos."""

    def __init__(self, root_document: Dict[str, Any]) -> None:
        self._root = root_document

    def resolve(self, node: Any, _visited: FrozenSet[str] = frozenset()) -> Any:
        """Resuelve recursivamente cualquier nodo OpenAPI (dict, list o primitivo)."""
        if isinstance(node, list):
            return [self.resolve(item, _visited) for item in node]

        if not isinstance(node, dict):
            return node

        if "$ref" in node:
            return self._resolve_ref_node(node, _visited)

        resolved: Dict[str, Any] = {
            key: self.resolve(value, _visited)
            for key, value in node.items()
            if key != "allOf"
        }

        if "allOf" in node and isinstance(node["allOf"], list):
            resolved = self._merge_all_of(resolved, node["allOf"], _visited)

        return resolved

    def _resolve_ref_node(
        self, node: Dict[str, Any], visited: FrozenSet[str]
    ) -> Any:
        """Expande un nodo con '$ref', preservando atributos hermanos (OpenAPI 3.1)."""
        ref = node["$ref"]
        if not isinstance(ref, str):
            raise RefResolutionError(f"Valor inválido para '$ref': {ref!r}")

        if ref in visited:
            return {"type": "object", "x-circular-ref": ref}

        target = _lookup_json_pointer(self._root, ref)
        expanded = self.resolve(target, visited | {ref})

        sibling_overrides = {
            key: self.resolve(value, visited)
            for key, value in node.items()
            if key != "$ref"
        }
        if isinstance(expanded, dict) and sibling_overrides:
            return {**expanded, **sibling_overrides}

        return expanded

    def _merge_all_of(
        self,
        base: Dict[str, Any],
        all_of_items: List[Any],
        visited: FrozenSet[str],
    ) -> Dict[str, Any]:
        """Combina esquemas dentro de 'allOf' unificando propiedades y campos requeridos."""
        merged_props: Dict[str, Any] = dict(base.get("properties", {}))
        merged_required: List[str] = list(base.get("required", []))
        result = dict(base)

        for item in all_of_items:
            resolved_item = self.resolve(item, visited)
            if not isinstance(resolved_item, dict):
                continue

            for key, value in resolved_item.items():
                if key == "properties" and isinstance(value, dict):
                    merged_props.update(value)
                elif key == "required" and isinstance(value, list):
                    for req_field in value:
                        if req_field not in merged_required:
                            merged_required.append(req_field)
                elif key not in result:
                    result[key] = value

        if merged_props:
            result["properties"] = merged_props
            result.setdefault("type", "object")
        if merged_required:
            result["required"] = merged_required

        return result
