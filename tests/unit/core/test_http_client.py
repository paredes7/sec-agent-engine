"""Pruebas unitarias asíncronas para app/core/http_client.py."""

import httpx
import pytest

from app.core import AsyncSecurityHttpClient, HttpTransportError, PreparedHttpRequest
from app.models import EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation

pytestmark = pytest.mark.unit


async def test_client_sends_auth_only_when_endpoint_requires_it() -> None:
    """Adjunta cabeceras de sesión únicamente en endpoints protegidos."""
    seen_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization"))
        return httpx.Response(200, json={"path": request.url.path})

    public_ep = EndpointDefinition(path="/public", method=HttpMethod.GET, auth_required=False)
    private_ep = EndpointDefinition(path="/private", method=HttpMethod.GET, auth_required=True)

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(handler)) as client:
        client.set_auth_headers({"Authorization": "Bearer secret"})
        await client.send_endpoint(public_ep, "http://app.local")
        await client.send_endpoint(private_ep, "http://app.local")

    assert seen_auth == [None, "Bearer secret"]


async def test_client_retries_on_429_and_succeeds() -> None:
    """Reintenta automáticamente ante HTTP 429 hasta obtener respuesta exitosa."""
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return httpx.Response(429, headers={"Retry-After": "0"}, text="slow down")
        return httpx.Response(200, text="ok")

    ep = EndpointDefinition(
        path="/search",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="q", location=ParameterLocation.QUERY)],
    )
    async with AsyncSecurityHttpClient(
        max_retries=2, respect_waf_backoff=False, transport=httpx.MockTransport(handler)
    ) as client:
        res = await client.send_endpoint(ep, "http://app.local", {"q": "test"})

    assert attempts == 2
    assert res.snapshot.status_code == 200
    assert res.waf_status.detected is False


async def test_client_raises_transport_error_outside_context_or_on_network_failure() -> None:
    """Lanza HttpTransportError si no se usa 'async with' o si agota reintentos de red."""
    client = AsyncSecurityHttpClient()
    req = PreparedHttpRequest(method=HttpMethod.GET, url="http://app.local/test")
    with pytest.raises(HttpTransportError, match="async with"):
        await client.send_prepared(req)

    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    async with AsyncSecurityHttpClient(
        max_retries=1, transport=httpx.MockTransport(failing_handler)
    ) as failing_client:
        with pytest.raises(HttpTransportError, match="Fallo de red"):
            await failing_client.send_prepared(req)
