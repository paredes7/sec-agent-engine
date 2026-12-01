"""Pruebas unitarias para el subpaquete app/parsers/openapi/."""

import json

import pytest

from app.models import ApiContextSpec, AuthType, ParameterLocation, SourceFormat
from app.parsers import ContextParseError, OpenAPIParser

pytestmark = pytest.mark.unit


def test_openapi_spec_extracts_metadata_params_and_security(openapi_spec: ApiContextSpec) -> None:
    """Verifica metadatos, seguridad heredada/pública y extracción de parámetros."""
    assert openapi_spec.title == "SecAgent Lab Vulnerable API"
    assert openapi_spec.base_url == "http://localhost:3000"
    assert openapi_spec.source_format == SourceFormat.OPENAPI
    assert {f.auth_type for f in openapi_spec.auth_flows} == {AuthType.BEARER, AuthType.API_KEY}

    search_ep = openapi_spec.get_endpoint("GET /api/products/search")
    assert search_ep is not None
    assert search_ep.auth_required is False
    assert [p.name for p in search_ep.parameters] == ["q", "limit"]
    assert search_ep.parameters[0].required is True
    assert search_ep.parameters[1].default_value == 10

    order_create = openapi_spec.get_endpoint("POST /api/orders")
    assert order_create is not None
    assert order_create.auth_required is True
    body_names = {p.name for p in order_create.parameters}
    assert body_names == {
        "created_at",
        "product_id",
        "quantity",
        "shipping_address.city",
        "shipping_address.zip_code",
    }
    assert all(p.location == ParameterLocation.BODY for p in order_create.parameters)


def test_openapi_parser_accepts_json_contracts() -> None:
    """Soporta especificaciones OpenAPI serializadas en JSON además de YAML."""
    json_contract = json.dumps(
        {
            "openapi": "3.0.1",
            "info": {"title": "JSON API", "version": "2.0.0"},
            "paths": {
                "/ping": {
                    "get": {
                        "summary": "Healthcheck",
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
    )
    spec = OpenAPIParser().parse_content(json_contract)
    assert spec.title == "JSON API"
    assert spec.get_endpoint("GET /ping") is not None


def test_openapi_parser_rejects_invalid_documents() -> None:
    """Lanza ContextParseError ante entradas vacías o sin estructura OpenAPI."""
    parser = OpenAPIParser()

    with pytest.raises(ContextParseError):
        parser.parse_content("")

    with pytest.raises(ContextParseError):
        parser.parse_content("title: not openapi\npaths: {}")
