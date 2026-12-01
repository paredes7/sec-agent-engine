"""Pruebas unitarias para la fachada app/parsers/context_loader.py."""

from pathlib import Path

import pytest

from app.models import SourceFormat
from app.parsers import ContextParseError, load_api_context, load_api_context_from_text

pytestmark = pytest.mark.unit


def test_load_api_context_detects_yaml_and_markdown_files(
    sample_openapi_path: Path, sample_markdown_path: Path
) -> None:
    """Selecciona automáticamente el parser correcto según la extensión del archivo."""
    yaml_spec = load_api_context(sample_openapi_path)
    md_spec = load_api_context(sample_markdown_path)

    assert yaml_spec.source_format == SourceFormat.OPENAPI
    assert md_spec.source_format == SourceFormat.MARKDOWN


def test_load_api_context_from_text_supports_both_formats() -> None:
    """Carga contratos en memoria indicando SourceFormat explícito."""
    yaml_text = """
openapi: 3.0.0
info:
  title: Inline API
paths:
  /status:
    get:
      summary: OK
"""
    md_text = """
# Inline MD
| Método | Ruta |
| :--- | :--- |
| GET | /status |
"""
    assert load_api_context_from_text(yaml_text, SourceFormat.OPENAPI).title == "Inline API"
    assert load_api_context_from_text(md_text, SourceFormat.MARKDOWN).title == "Inline MD"


def test_load_api_context_rejects_missing_or_unsupported_files(tmp_path: Path) -> None:
    """Lanza ContextParseError si el archivo no existe o la extensión no es válida."""
    with pytest.raises(ContextParseError, match="No se encontró"):
        load_api_context(tmp_path / "missing.yaml")

    bad_file = tmp_path / "contract.txt"
    bad_file.write_text("hola", encoding="utf-8")
    with pytest.raises(ContextParseError, match="Extensión no soportada"):
        load_api_context(bad_file)
