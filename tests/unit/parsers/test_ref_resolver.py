"""Pruebas unitarias para app/parsers/openapi/ref_resolver.py."""

import pytest

from app.parsers import OpenAPIRefResolver, RefResolutionError

pytestmark = pytest.mark.unit


def test_resolves_nested_refs_allof_and_sibling_overrides() -> None:
    """Expande $ref anidados, fusiona allOf y preserva atributos hermanos."""
    doc = {
        "components": {
            "schemas": {
                "Base": {
                    "type": "object",
                    "required": ["id"],
                    "properties": {"id": {"type": "integer"}},
                },
                "User": {
                    "allOf": [
                        {"$ref": "#/components/schemas/Base"},
                        {
                            "type": "object",
                            "required": ["email"],
                            "properties": {"email": {"type": "string", "format": "email"}},
                        },
                    ]
                },
            }
        }
    }

    resolved = OpenAPIRefResolver(doc).resolve(
        {"$ref": "#/components/schemas/User", "description": "Payload de usuario"}
    )
    assert resolved["description"] == "Payload de usuario"
    assert resolved["required"] == ["id", "email"]
    assert set(resolved["properties"].keys()) == {"id", "email"}


def test_decodes_rfc6901_escaped_pointer_segments() -> None:
    """Decodifica correctamente segmentos escapados '~1' y '~0'."""
    doc = {
        "paths": {
            "/users~profile": {
                "get": {"summary": "Ruta con barra escapada"}
            }
        }
    }
    resolved = OpenAPIRefResolver(doc).resolve({"$ref": "#/paths/~1users~0profile/get"})
    assert resolved["summary"] == "Ruta con barra escapada"


def test_handles_circular_reference_without_infinite_recursion() -> None:
    """Corta referencias autorreferenciadas de forma segura con x-circular-ref."""
    doc = {
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "parent": {"$ref": "#/components/schemas/Node"},
                    },
                }
            }
        }
    }
    resolved = OpenAPIRefResolver(doc).resolve({"$ref": "#/components/schemas/Node"})
    assert resolved["properties"]["name"]["type"] == "string"
    assert resolved["properties"]["parent"]["x-circular-ref"] == "#/components/schemas/Node"


def test_raises_on_missing_or_external_ref() -> None:
    """Lanza RefResolutionError ante rutas rotas o referencias externas."""
    resolver = OpenAPIRefResolver({"components": {"schemas": {}}})

    with pytest.raises(RefResolutionError, match="ruta inexistente"):
        resolver.resolve({"$ref": "#/components/schemas/DoesNotExist"})

    with pytest.raises(RefResolutionError, match="punteros internos"):
        resolver.resolve({"$ref": "https://example.com/schema.yaml"})
