"""Pruebas unitarias para app/parsers/dependency_graph.py."""

import pytest

from app.models import (
    ApiContextSpec,
    AuthDependency,
    AuthType,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    SourceFormat,
)
from app.parsers import enrich_dependency_graph

pytestmark = pytest.mark.unit


def test_enrich_links_auth_resources_stored_xss_and_sorts_topologically() -> None:
    """Verifica aristas auth_session, resource_creation, stored_xss_sink y orden Kahn."""
    raw_spec = ApiContextSpec(
        source_format=SourceFormat.OPENAPI,
        auth_flows=[AuthDependency(scheme_name="BearerAuth", auth_type=AuthType.BEARER)],
        endpoints=[
            EndpointDefinition(
                path="/api/orders/{id}",
                method=HttpMethod.GET,
                auth_required=True,
                parameters=[ParameterDefinition(name="id", location=ParameterLocation.PATH, required=True)],
            ),
            EndpointDefinition(
                path="/api/comments",
                method=HttpMethod.GET,
            ),
            EndpointDefinition(
                path="/api/comments",
                method=HttpMethod.POST,
                auth_required=True,
                parameters=[ParameterDefinition(name="body", location=ParameterLocation.BODY, data_type="string")],
            ),
            EndpointDefinition(
                path="/api/orders",
                method=HttpMethod.POST,
                auth_required=True,
                parameters=[ParameterDefinition(name="item_id", location=ParameterLocation.BODY, data_type="integer")],
            ),
            EndpointDefinition(
                path="/auth/login",
                method=HttpMethod.POST,
                parameters=[
                    ParameterDefinition(name="username", location=ParameterLocation.BODY),
                    ParameterDefinition(name="password", location=ParameterLocation.BODY),
                ],
            ),
        ],
    )

    enriched = enrich_dependency_graph(raw_spec)
    keys = [ep.operation_key for ep in enriched.endpoints]

    assert keys.index("POST /auth/login") < keys.index("POST /api/orders")
    assert keys.index("POST /api/orders") < keys.index("GET /api/orders/{id}")
    assert enriched.auth_flows[0].token_endpoint == "POST /auth/login"
    assert enriched.auth_flows[0].credential_fields == ["username", "password"]

    order_get = enriched.get_endpoint("GET /api/orders/{id}")
    assert order_get is not None
    assert set(order_get.depends_on) == {"POST /auth/login", "POST /api/orders"}

    comment_post = enriched.get_endpoint("POST /api/comments")
    assert comment_post is not None
    assert comment_post.stored_sink_targets == ["GET /api/comments"]

    reasons = {edge.reason for edge in enriched.dependency_edges}
    assert reasons == {"auth_session", "resource_creation", "stored_xss_sink"}


def test_topological_sort_survives_hypothetical_cycle() -> None:
    """Si existiera una dependencia cíclica explícita, no pierde ningún endpoint."""
    raw_spec = ApiContextSpec(
        source_format=SourceFormat.OPENAPI,
        endpoints=[
            EndpointDefinition(path="/a", method=HttpMethod.GET, depends_on=["GET /b"]),
            EndpointDefinition(path="/b", method=HttpMethod.GET, depends_on=["GET /a"]),
        ],
    )
    enriched = enrich_dependency_graph(raw_spec)
    assert {ep.operation_key for ep in enriched.endpoints} == {"GET /a", "GET /b"}
