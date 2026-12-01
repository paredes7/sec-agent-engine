"""Lector de metadatos y tablas de endpoints en documentos Markdown."""

import re
from typing import Dict, List, Optional, Tuple

from app.utils import MARKDOWN_COLUMN_ALIASES

_SEPARATOR_ROW_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")
_BASE_URL_RE = re.compile(
    r"(?im)^(?:\*\*|[-*]\s*)?(?:base\s*url|url\s*base|servidor)\s*:\s*(?:\*\*)?\s*(https?://\S+)"
)
_H1_RE = re.compile(r"(?m)^#\s+(.+?)\s*$")


def _split_md_row(line: str) -> List[str]:
    """Divide una fila de tabla Markdown en celdas limpias."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip().strip("`") for cell in stripped.split("|")]


def extract_markdown_metadata(content: str) -> Tuple[str, Optional[str]]:
    """Extrae título principal (H1) y URL base opcional del documento Markdown."""
    title_match = _H1_RE.search(content)
    title = title_match.group(1).strip() if title_match else "Markdown API Spec"

    url_match = _BASE_URL_RE.search(content)
    base_url = url_match.group(1).strip() if url_match else None
    return title, base_url


def extract_table_rows(content: str) -> List[Dict[str, str]]:
    """Extrae filas normalizadas desde todas las tablas de endpoints en Markdown."""
    lines = content.splitlines()
    rows: List[Dict[str, str]] = []
    idx = 0

    while idx < len(lines) - 1:
        if "|" in lines[idx] and _SEPARATOR_ROW_RE.match(lines[idx + 1]):
            headers = _split_md_row(lines[idx])
            col_map = {
                MARKDOWN_COLUMN_ALIASES[h.lower()]: pos
                for pos, h in enumerate(headers)
                if h.lower() in MARKDOWN_COLUMN_ALIASES
            }
            idx += 2
            if "method" in col_map and "path" in col_map:
                while idx < len(lines) and "|" in lines[idx] and lines[idx].strip():
                    cells = _split_md_row(lines[idx])
                    rows.append(
                        {
                            field: cells[pos] if pos < len(cells) else ""
                            for field, pos in col_map.items()
                        }
                    )
                    idx += 1
                continue
        idx += 1

    return rows
