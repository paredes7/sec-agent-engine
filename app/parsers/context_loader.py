"""Fachada única del Módulo 1 para cargar contratos OpenAPI o Markdown."""

from pathlib import Path

from app.models import ApiContextSpec, SourceFormat
from app.parsers.exceptions import ContextParseError
from app.parsers.markdown import MarkdownParser
from app.parsers.openapi import OpenAPIParser

_OPENAPI_EXTENSIONS = {".yaml", ".yml", ".json"}
_MARKDOWN_EXTENSIONS = {".md", ".markdown"}


def load_api_context(file_path: str | Path) -> ApiContextSpec:
    """Detecta el formato del archivo por extensión y delega al parser correspondiente."""
    path_obj = Path(file_path)
    if not path_obj.is_file():
        raise ContextParseError(f"No se encontró el archivo de especificación: '{path_obj}'.")

    ext = path_obj.suffix.lower()
    if ext in _OPENAPI_EXTENSIONS:
        return OpenAPIParser().parse_file(path_obj)
    if ext in _MARKDOWN_EXTENSIONS:
        return MarkdownParser().parse_file(path_obj)

    raise ContextParseError(
        f"Extensión no soportada '{ext}'. Formatos admitidos: YAML, JSON y Markdown."
    )


def load_api_context_from_text(
    raw_content: str, source_format: SourceFormat
) -> ApiContextSpec:
    """Carga un contrato desde texto en memoria según el formato especificado."""
    if source_format == SourceFormat.OPENAPI:
        return OpenAPIParser().parse_content(raw_content)
    if source_format == SourceFormat.MARKDOWN:
        return MarkdownParser().parse_content(raw_content)

    raise ContextParseError(f"Formato de origen no soportado: {source_format!r}")
