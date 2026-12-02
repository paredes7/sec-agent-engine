# `app/utils/` — Utilidades y Diccionarios Compartidos

## Propósito
Centraliza diccionarios de normalización, firmas reutilizables y constantes transversales que pueden ser consumidas por cualquier módulo del motor (`parsers`, `core`, `verifiers`, `agent`, `api`).

---

## Contenido

| Archivo | Contenido | Uso |
| :--- | :--- | :--- |
| [`dictionaries.py`](./dictionaries.py) | `MARKDOWN_COLUMN_ALIASES` | Mapeo de sinónimos en español e inglés para normalizar encabezados de tablas Markdown. |
| [`waf_signatures.py`](./waf_signatures.py) | `WAF_HEADER_SIGNATURES`, `WAF_BODY_SIGNATURES` | Firmas de proveedores WAF (Cloudflare, AWS WAF, ModSecurity, Imperva, Sucuri, Akamai). |
| [`sqli_signatures.py`](./sqli_signatures.py) | `FORBIDDEN_SQL_KEYWORDS`, `SQL_ERROR_PATTERNS`, sondas SQLi | Firmas de errores nativos por SGBD y palabras prohibidas por ética. |
| [`xss_patterns.py`](./xss_patterns.py) | `XSS_FORBIDDEN_PATTERNS`, `XSS_CONTEXT_PAYLOADS`, canarios | Reglas anti-exfiltración y plantillas benignas por contexto sintáctico XSS. |
