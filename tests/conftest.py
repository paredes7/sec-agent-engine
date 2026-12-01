"""Fixtures compartidas de pytest para la suite de pruebas."""

from pathlib import Path

import pytest

from app.models import ApiContextSpec
from app.parsers import load_api_context

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def sample_openapi_path() -> Path:
    """Ruta al contrato OpenAPI de muestra."""
    return FIXTURES_DIR / "sample_openapi.yaml"


@pytest.fixture(scope="session")
def sample_markdown_path() -> Path:
    """Ruta al contrato Markdown de muestra."""
    return FIXTURES_DIR / "sample_endpoints.md"


@pytest.fixture(scope="session")
def openapi_spec(sample_openapi_path: Path) -> ApiContextSpec:
    """Contrato OpenAPI parseado y enriquecido con su grafo de dependencias."""
    return load_api_context(sample_openapi_path)


@pytest.fixture(scope="session")
def markdown_spec(sample_markdown_path: Path) -> ApiContextSpec:
    """Contrato Markdown parseado y enriquecido con su grafo de dependencias."""
    return load_api_context(sample_markdown_path)
