"""Pruebas unitarias para los modelos de dominio en app/models/."""

import pytest
from pydantic import ValidationError

from app.models import (
    ApiContextSpec,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    SourceFormat,
)

pytestmark = pytest.mark.unit


def test_endpoint_normalization_and_operation_key() -> None:
    """Normaliza rutas, métodos HTTP, tipos de dato y activa auth_required."""
    endpoint = EndpointDefinition(
        path="api/products/search",
        method="get",
        parameters=[
            ParameterDefinition(
                name="q",
                location=ParameterLocation.QUERY,
                data_type="String",
                required=True,
            )
        ],
        auth_schemes=["BearerAuth"],
    )

    assert endpoint.path == "/api/products/search"
    assert endpoint.method == HttpMethod.GET
    assert endpoint.operation_key == "GET /api/products/search"
    assert endpoint.parameters[0].data_type == "string"
    assert endpoint.auth_required is True


def test_duplicate_parameter_in_same_location_raises_error() -> None:
    """Rechaza parámetros repetidos dentro de la misma ubicación HTTP."""
    with pytest.raises(ValidationError, match="Parámetro duplicado"):
        EndpointDefinition(
            path="/api/items",
            method=HttpMethod.GET,
            parameters=[
                ParameterDefinition(name="id", location=ParameterLocation.QUERY),
                ParameterDefinition(name="id", location=ParameterLocation.QUERY),
            ],
        )


def test_same_parameter_name_in_different_locations_is_allowed() -> None:
    """Permite parámetros homónimos si pertenecen a ubicaciones distintas."""
    endpoint = EndpointDefinition(
        path="/api/items/{id}",
        method=HttpMethod.PUT,
        parameters=[
            ParameterDefinition(name="id", location=ParameterLocation.PATH, required=True),
            ParameterDefinition(name="id", location=ParameterLocation.BODY),
        ],
    )
    assert len(endpoint.get_parameters_by_location(ParameterLocation.PATH)) == 1
    assert len(endpoint.get_parameters_by_location(ParameterLocation.BODY)) == 1


def test_api_context_spec_normalizes_base_url_and_rejects_duplicate_ops() -> None:
    """Limpia barras finales de base_url y evita operaciones duplicadas."""
    spec = ApiContextSpec(
        title="Demo",
        base_url="http://localhost:3000/",
        source_format=SourceFormat.OPENAPI,
        endpoints=[EndpointDefinition(path="/health", method=HttpMethod.GET)],
    )
    assert spec.base_url == "http://localhost:3000"
    assert spec.get_endpoint("GET /health") is not None
    assert spec.get_endpoint("POST /missing") is None

    with pytest.raises(ValidationError, match="Operación duplicada"):
        ApiContextSpec(
            source_format=SourceFormat.OPENAPI,
            endpoints=[
                EndpointDefinition(path="/health", method=HttpMethod.GET),
                EndpointDefinition(path="health", method="get"),
            ],
        )
