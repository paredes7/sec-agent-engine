"""Pruebas unitarias para app/core/request_builder.py."""

import pytest

from app.core import RequestBuildError, build_http_request
from app.models import EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation

pytestmark = pytest.mark.unit


def test_build_http_request_routes_all_locations_and_nested_json() -> None:
    """Construye path, query, headers, cookies y JSON anidado desde claves con punto."""
    endpoint = EndpointDefinition(
        path="/api/orders/{order_id}",
        method=HttpMethod.POST,
        content_type="application/json",
        parameters=[
            ParameterDefinition(name="order_id", location=ParameterLocation.PATH, required=True),
            ParameterDefinition(name="expand", location=ParameterLocation.QUERY),
            ParameterDefinition(name="X-Trace", location=ParameterLocation.HEADER),
            ParameterDefinition(name="session_id", location=ParameterLocation.COOKIE),
            ParameterDefinition(name="shipping.city", location=ParameterLocation.BODY),
            ParameterDefinition(name="shipping.zip", location=ParameterLocation.BODY),
        ],
    )

    prep = build_http_request(
        endpoint=endpoint,
        base_url="http://localhost:3000/",
        param_values={
            "order_id": "10/20",
            "expand": "items",
            "X-Trace": "abc",
            "session_id": "s123",
            "shipping.city": "Cochabamba",
            "shipping.zip": "0000",
        },
        auth_headers={"Authorization": "Bearer tok"},
    )

    assert prep.url == "http://localhost:3000/api/orders/10%2F20"
    assert prep.query_params == {"expand": "items"}
    assert prep.headers == {"Authorization": "Bearer tok", "X-Trace": "abc"}
    assert prep.cookies == {"session_id": "s123"}
    assert prep.json_body == {"shipping": {"city": "Cochabamba", "zip": "0000"}}
    assert prep.form_body is None


def test_build_http_request_uses_form_body_for_urlencoded() -> None:
    """Usa form_body cuando el content_type es application/x-www-form-urlencoded."""
    endpoint = EndpointDefinition(
        path="/login",
        method=HttpMethod.POST,
        content_type="application/x-www-form-urlencoded",
        parameters=[ParameterDefinition(name="user", location=ParameterLocation.BODY)],
    )
    prep = build_http_request(endpoint, "http://localhost:3000", {"user": "jhoel"})
    assert prep.json_body is None
    assert prep.form_body == {"user": "jhoel"}


def test_build_http_request_validates_base_url_and_path_params() -> None:
    """Lanza RequestBuildError si falta base_url o un parámetro '{id}' de ruta."""
    endpoint = EndpointDefinition(
        path="/api/items/{id}",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="id", location=ParameterLocation.PATH, required=True)],
    )

    with pytest.raises(RequestBuildError, match="base_url"):
        build_http_request(endpoint, base_url="  ")

    with pytest.raises(RequestBuildError, match="parámetro de ruta"):
        build_http_request(endpoint, base_url="http://localhost:3000", param_values={})
