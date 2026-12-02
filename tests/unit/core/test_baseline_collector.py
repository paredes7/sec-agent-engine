"""Pruebas unitarias para app/core/baseline_collector.py."""

import uuid

import httpx
import pytest

from app.core import (
    AsyncSecurityHttpClient,
    BaselineCollector,
    RequestBuildError,
    generate_benign_value,
)
from app.models import ApiContextSpec, EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation, SourceFormat

pytestmark = pytest.mark.unit


def test_generate_benign_value_respects_priority_and_formats() -> None:
    """Prioriza example > default > enum > data_format > data_type."""
    p_example = ParameterDefinition(name="a", location=ParameterLocation.QUERY, example="custom")
    p_default = ParameterDefinition(name="b", location=ParameterLocation.QUERY, default_value=7)
    p_enum = ParameterDefinition(name="c", location=ParameterLocation.QUERY, enum_values=["ASC", "DESC"])
    p_email = ParameterDefinition(name="d", location=ParameterLocation.BODY, data_format="email")
    p_int = ParameterDefinition(name="e", location=ParameterLocation.PATH, data_type="integer")

    assert generate_benign_value(p_example) == "custom"
    assert generate_benign_value(p_default) == 7
    assert generate_benign_value(p_enum) == "ASC"
    assert generate_benign_value(p_email) == "audit@example.com"
    assert generate_benign_value(p_int) == 1


async def test_collect_api_baselines_calibrates_all_endpoints(openapi_spec: ApiContextSpec) -> None:
    """Calibra todos los endpoints del contrato OpenAPI calculando métricas estables."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/categories":
            return httpx.Response(500, text="Natural server error")
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json", "X-Content-Type-Options": "nosniff"},
            json={"trace": str(uuid.uuid4()), "path": request.url.path},
        )

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(handler)) as client:
        collector = BaselineCollector(client)
        baselines = await collector.collect_api_baselines(openapi_spec, samples=3)

    assert len(baselines) == len(openapi_spec.endpoints)

    search_base = baselines["GET /api/products/search"]
    assert search_base.sample_count == 3
    assert search_base.status_code == 200
    assert search_base.is_naturally_failing is False
    assert search_base.nosniff_enabled is True
    assert "<UUID>" in search_base.normalized_body

    cat_base = baselines["GET /api/categories"]
    assert cat_base.status_code == 500
    assert cat_base.is_naturally_failing is True


async def test_collect_api_baselines_requires_base_url() -> None:
    """Lanza RequestBuildError si ni el contrato ni la llamada proveen base_url."""
    spec = ApiContextSpec(
        source_format=SourceFormat.OPENAPI,
        endpoints=[EndpointDefinition(path="/health", method=HttpMethod.GET)],
    )
    async with AsyncSecurityHttpClient() as client:
        collector = BaselineCollector(client)
        with pytest.raises(RequestBuildError, match="base_url"):
            await collector.collect_api_baselines(spec)
