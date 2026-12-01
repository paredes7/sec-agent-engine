# `app/parsers/markdown/` — Subpaquete Parser Markdown

## Propósito
Fragmenta en módulos pequeños la lectura e interpretación de especificaciones de API documentadas mediante tablas Markdown.

---

## Archivos del Subpaquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`table_reader.py`](./table_reader.py) | Extracción de título (`H1`), `Base URL` y filas normalizadas desde tablas Markdown. |
| [`cell_parser.py`](./cell_parser.py) | Interpretación de celdas de parámetros (`query`/`path`/`body`, tipos) y reglas de autenticación. |
| [`parser.py`](./parser.py) | Orquestador `MarkdownParser` que construye el `ApiContextSpec` y lo enlaza al grafo de estado. |
