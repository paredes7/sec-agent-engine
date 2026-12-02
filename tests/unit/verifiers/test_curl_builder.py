"""Pruebas unitarias para app/verifiers/curl_builder.py."""

import pytest

from app.core import build_http_request
from app.models import EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation
from app.verifiers import build_reproduction_curl

pytestmark = pytest.mark.unit


def test_build_reproduction_curl_for_get_with_redacted_auth() -> None:
    """Genera curl GET con query codificada y cabecera Authorization redactada."""
    ep = EndpointDefinition(
        path="/api/products/search",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="q", location=ParameterLocation.QUERY)],
    )
    prep = build_http_request(
        ep,
        "http://localhost:3000",
        param_values={"q": "' OR 1=1 --"},
        auth_headers={"Authorization": "Bearer supersecret"},
    )
    cmd = build_reproduction_curl(prep, redact_auth=True)
    assert cmd.startswith("curl -X GET ")
    assert "http://localhost:3000/api/products/search?q=" in cmd
    assert "<REDACTED>" in cmd
    assert "supersecret" not in cmd


def test_build_reproduction_curl_for_post_json_and_cookies() -> None:
    """Incluye cuerpo JSON y cookies cuando están presentes."""
    ep = EndpointDefinition(
        path="/api/comments",
        method=HttpMethod.POST,
        content_type="application/json",
        parameters=[
            ParameterDefinition(name="content", location=ParameterLocation.BODY),
            ParameterDefinition(name="sid", location=ParameterLocation.COOKIE),
        ],
    )
    prep = build_http_request(ep, "http://localhost:3000", {"content": "hola", "sid": "xyz"})
    cmd = build_reproduction_curl(prep)
    assert "-X POST" in cmd
    assert "-b 'sid=xyz'" in cmd or '-b "sid=xyz"' in cmd or "-b sid=xyz" in cmd
    assert '{"content": "hola"}' in cmd
