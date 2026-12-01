"""Orquestador del parser complementario para documentación en Markdown."""

from pathlib import Path
from typing import Dict, List, Optional

from app.models import ApiContextSpec, EndpointDefinition, HttpMethod, SourceFormat
from app.parsers.dependency_graph import enrich_dependency_graph
from app.parsers.exceptions import ContextParseError
from app.parsers.markdown.cell_parser import (
    infer_auth_flows,
    parse_auth_cell,
    parse_parameters_cell,
)
from app.parsers.markdown.table_reader import (
    extract_markdown_metadata,
    extract_table_rows,
)

_VALID_METHODS = {m.value for m in HttpMethod}


class MarkdownParser:
    """Parser determinista de tablas de endpoints en Markdown a ApiContextSpec."""

    def parse_file(self, file_path: str | Path) -> ApiContextSpec:
        """Lee un archivo Markdown desde disco y retorna su ApiContextSpec."""
        path_obj = Path(file_path)
        if not path_obj.is_file():
            raise ContextParseError(f"No se encontró el archivo Markdown: '{path_obj}'.")

        try:
            content = path_obj.read_text(encoding="utf-8")
        except OSError as exc:
            raise ContextParseError(f"No se pudo leer '{path_obj}': {exc}") from exc

        return self.parse_content(content)

    def parse_content(self, raw_content: str, build_graph: bool = True) -> ApiContextSpec:
        """Extrae metadatos y endpoints desde tablas Markdown."""
        if not raw_content or not raw_content.strip():
            raise ContextParseError("El documento Markdown está vacío.")

        title, base_url = extract_markdown_metadata(raw_content)
        rows = extract_table_rows(raw_content)

        endpoints: List[EndpointDefinition] = []
        for row in rows:
            endpoint = self._build_endpoint_from_row(row)
            if endpoint is not None:
                endpoints.append(endpoint)

        if not endpoints:
            raise ContextParseError(
                "No se encontraron tablas válidas de endpoints (Método / Ruta) en el Markdown."
            )

        spec = ApiContextSpec(
            title=title,
            source_format=SourceFormat.MARKDOWN,
            base_url=base_url,
            auth_flows=infer_auth_flows(endpoints),
            endpoints=endpoints,
        )
        return enrich_dependency_graph(spec) if build_graph else spec

    def _build_endpoint_from_row(
        self, row: Dict[str, str]
    ) -> Optional[EndpointDefinition]:
        """Convierte una fila normalizada de tabla Markdown en EndpointDefinition."""
        method_raw = row.get("method", "").strip().upper()
        path_raw = row.get("path", "").strip()
        if method_raw not in _VALID_METHODS or not path_raw:
            return None

        method = HttpMethod(method_raw)
        auth_required, auth_schemes = parse_auth_cell(row.get("auth", ""))
        parameters = parse_parameters_cell(row.get("params", ""), method, path_raw)
        description = row.get("description", "").strip() or None

        return EndpointDefinition(
            path=path_raw,
            method=method,
            summary=description,
            parameters=parameters,
            auth_required=auth_required,
            auth_schemes=auth_schemes,
        )
