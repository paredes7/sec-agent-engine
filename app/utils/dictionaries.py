"""Diccionarios y tablas de mapeo reutilizables entre módulos."""

from typing import Dict

MARKDOWN_COLUMN_ALIASES: Dict[str, str] = {
    "metodo": "method",
    "método": "method",
    "method": "method",
    "verbo": "method",
    "ruta": "path",
    "path": "path",
    "endpoint": "path",
    "url": "path",
    "uri": "path",
    "parametros": "params",
    "parámetros": "params",
    "params": "params",
    "parameters": "params",
    "campos": "params",
    "autenticacion": "auth",
    "autenticación": "auth",
    "auth": "auth",
    "seguridad": "auth",
    "security": "auth",
    "descripcion": "description",
    "descripción": "description",
    "description": "description",
    "resumen": "description",
    "summary": "description",
}
