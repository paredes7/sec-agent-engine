# `app/parsers/openapi/` — Subpaquete Parser OpenAPI

## Propósito
Fragmenta en módulos pequeños y de responsabilidad única la interpretación de contratos OpenAPI 3.0/3.1 (YAML y JSON).

---

## Archivos del Subpaquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`ref_resolver.py`](./ref_resolver.py) | Expansión recursiva de `$ref` y combinación `allOf` con corte seguro de ciclos. |
| [`security_extractor.py`](./security_extractor.py) | Mapeo de `securitySchemes` (`Bearer`, `Basic`, `apiKey`, `OAuth2`) y resolución de seguridad por operación. |
| [`parameter_extractor.py`](./parameter_extractor.py) | Extracción de parámetros (`query`, `path`, `header`, `cookie`) y aplanamiento de esquemas `requestBody`. |
| [`parser.py`](./parser.py) | Orquestador `OpenAPIParser` que integra las piezas en un `ApiContextSpec`. |
