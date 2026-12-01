"""Pruebas unitarias para el subpaquete app/parsers/markdown/."""

import pytest

from app.models import ApiContextSpec, ParameterLocation, SourceFormat
from app.parsers import ContextParseError, MarkdownParser

pytestmark = pytest.mark.unit


def test_markdown_spec_extracts_endpoints_and_graph(markdown_spec: ApiContextSpec) -> None:
    """Valida lectura de metadatos, tipos y grafo sobre sample_endpoints.md."""
    assert markdown_spec.title == "SecAgent Lab Markdown API"
    assert markdown_spec.base_url == "http://localhost:4000"
    assert markdown_spec.source_format == SourceFormat.MARKDOWN

    keys = [ep.operation_key for ep in markdown_spec.endpoints]
    assert keys.index("POST /auth/login") < keys.index("POST /api/orders")
    assert keys.index("POST /api/orders") < keys.index("GET /api/orders/{order_id}")

    order_get = markdown_spec.get_endpoint("GET /api/orders/{order_id}")
    assert order_get is not None
    assert order_get.auth_required is True
    assert order_get.parameters[0].location == ParameterLocation.PATH
    assert order_get.parameters[0].data_type == "integer"

    comment_post = markdown_spec.get_endpoint("POST /api/comments")
    assert comment_post is not None
    assert comment_post.stored_sink_targets == ["GET /api/comments"]


def test_markdown_parser_supports_reordered_alias_columns_and_auto_path_params() -> None:
    """Usa app.utils.MARKDOWN_COLUMN_ALIASES con columnas desordenadas e infiere '{id}'."""
    md = """
# API Alias Test
| URI | Verbo | Campos | Seguridad | Resumen |
| :--- | :--- | :--- | :--- | :--- |
| /api/invoices/{invoice_id} | GET | format (query:string) | ApiKey | Obtener factura |
"""
    spec = MarkdownParser().parse_content(md)
    ep = spec.get_endpoint("GET /api/invoices/{invoice_id}")
    assert ep is not None
    assert ep.auth_required is True
    assert ep.auth_schemes == ["ApiKeyAuth"]
    names_locs = {(p.name, p.location) for p in ep.parameters}
    assert ("format", ParameterLocation.QUERY) in names_locs
    assert ("invoice_id", ParameterLocation.PATH) in names_locs


def test_markdown_parser_rejects_empty_or_tableless_content() -> None:
    """Lanza ContextParseError si el Markdown está vacío o no contiene tablas válidas."""
    parser = MarkdownParser()

    with pytest.raises(ContextParseError):
        parser.parse_content("   ")

    with pytest.raises(ContextParseError, match="tablas válidas"):
        parser.parse_content("# Solo título sin tablas")
