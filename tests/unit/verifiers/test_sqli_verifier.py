"""Pruebas unitarias para app/verifiers/sqli/."""

import asyncio
import uuid

import httpx
import pytest

from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import ConfidenceLevel, EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation
from app.verifiers import SQLInjectionVerifier

pytestmark = pytest.mark.unit


async def test_sqli_error_based_confirms_postgresql_and_ignores_preexisting_errors() -> None:
    """Detecta error nuevo de PostgreSQL y descarta errores que ya existían en reposo."""
    ep = EndpointDefinition(
        path="/api/search",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="q", location=ParameterLocation.QUERY, data_type="string")],
    )

    def vuln_handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if "'" in q:
            return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")
        return httpx.Response(200, json={"items": ["a"]})

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(vuln_handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=2)
        outcome = await SQLInjectionVerifier(client).verify_parameter(ep, ep.parameters[0], "http://app.local", base)

    assert outcome.vulnerable is True
    assert outcome.detected_dbms == "PostgreSQL"
    assert outcome.finding is not None
    assert outcome.finding.confidence.level == ConfidenceLevel.CONFIRMED
    assert outcome.finding.evidence.technique == "error_based"

    # Si el endpoint ya devolvía el mismo error en reposo, no debe dar falso positivo error-based
    def prebroken_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="ERROR: syntax error at or near \"'\" (pg_query())")

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(prebroken_handler)) as client:
        base_broken = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=1)
        out_broken = await SQLInjectionVerifier(client, enable_time_based=False).verify_parameter(
            ep, ep.parameters[0], "http://app.local", base_broken
        )
    assert out_broken.vulnerable is False


async def test_sqli_boolean_differential_ignores_uuid_noise() -> None:
    """Confirma Boolean-Based SQLi en 2 rondas aun con UUIDs dinámicos en cada respuesta."""
    ep = EndpointDefinition(
        path="/api/items",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="cat", location=ParameterLocation.QUERY, data_type="string")],
    )

    def bool_handler(request: httpx.Request) -> httpx.Response:
        cat = request.url.params.get("cat", "")
        if "'1'='2" in cat or "1=2" in cat or "'7'='8" in cat or "7=8" in cat:
            return httpx.Response(200, json={"trace": str(uuid.uuid4()), "items": []})
        return httpx.Response(
            200,
            json={"trace": str(uuid.uuid4()), "items": ["Producto A", "Producto B", "Producto C", "Producto D"]},
        )

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(bool_handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=2)
        outcome = await SQLInjectionVerifier(client, enable_time_based=False).verify_parameter(
            ep, ep.parameters[0], "http://app.local", base
        )

    assert outcome.vulnerable is True
    assert outcome.finding is not None
    assert outcome.finding.confidence.level == ConfidenceLevel.HIGH
    assert outcome.finding.evidence.technique == "boolean_differential"


async def test_sqli_time_based_requires_negative_control() -> None:
    """Confirma Time-Based si 1=1 demora y 1=2 responde rápido; descarta si todo está lento."""
    ep = EndpointDefinition(
        path="/api/recover",
        method=HttpMethod.POST,
        parameters=[ParameterDefinition(name="email", location=ParameterLocation.BODY, data_type="string")],
    )

    async def true_slow_handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode("utf-8")
        if "pg_sleep" in body and "1=1" in body:
            await asyncio.sleep(0.11)
        return httpx.Response(200, json={"sent": True})

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(true_slow_handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=2)
        outcome = await SQLInjectionVerifier(client, sleep_seconds=0.09, tolerance_seconds=0.02).verify_parameter(
            ep, ep.parameters[0], "http://app.local", base
        )

    assert outcome.vulnerable is True
    assert outcome.detected_dbms == "PostgreSQL"
    assert outcome.finding is not None
    assert outcome.finding.evidence.technique == "time_based"

    # Si tanto TRUE como FALSE tardan (congestión del servidor), el control negativo lo descarta
    async def always_slow_handler(request: httpx.Request) -> httpx.Response:
        if "pg_sleep" in request.content.decode("utf-8"):
            await asyncio.sleep(0.11)
        return httpx.Response(200, json={"sent": True})

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(always_slow_handler)) as client:
        base_s = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=2)
        out_congested = await SQLInjectionVerifier(client, sleep_seconds=0.09, tolerance_seconds=0.02).verify_parameter(
            ep, ep.parameters[0], "http://app.local", base_s, preferred_dbms="PostgreSQL"
        )

    assert out_congested.vulnerable is False
