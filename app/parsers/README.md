# `app/parsers/` — Módulo 1: Ingesta de Contexto y Grafo de Estado

## Propósito
Implementa la lógica de **análisis estático y contextual** encargada de leer especificaciones técnicas de aplicaciones web (**OpenAPI 3.0/3.1 en YAML/JSON** o tablas en **Markdown**) y convertirlas en estructuras operables y ordenadas para la auditoría.

---

## Responsabilidades
* Deserializar de forma segura contratos OpenAPI (`yaml.safe_load` / `json`).
* Resolver punteros `$ref` internos y composiciones `allOf` protegiendo contra referencias circulares.
* Extraer rutas, métodos HTTP, parámetros (`query`, `path`, `header`, `body`), tipos de datos, restricciones y descripciones semánticas.
* **Grafo de Dependencias y Estado (*Stateful Scanning*):**
  * Identificar endpoints de autenticación (`/auth/login`, esquemas Bearer/API Key/Cookies).
  * Resolver dependencias previas entre rutas (ej. crear un recurso antes de auditar su consulta por ID) y pares candidatos a Stored XSS.
  * Ordenar topológicamente los endpoints antes de entregar el `ApiContextSpec`.

---

## Dependencias y Límites
* **Depende de:** `app/models/` (`ApiContextSpec`, `EndpointDefinition`).
* **No realiza tráfico de red:** Este módulo opera 100% en memoria sobre archivos de entrada de forma determinista.

---

## Organización Modular
* [`exceptions.py`](./exceptions.py): Excepciones de dominio (`ContextParseError`, `RefResolutionError`).
* [`openapi/`](./openapi/README.md): Subpaquete modular para OpenAPI (`ref_resolver.py`, `security_extractor.py`, `parameter_extractor.py`, `parser.py`).
* [`markdown/`](./markdown/README.md): Subpaquete modular para Markdown (`table_reader.py`, `cell_parser.py`, `parser.py`).
* [`dependency_graph.py`](./dependency_graph.py): Constructor del grafo de autenticación, recursos `{id}`, Stored XSS y orden topológico.
* [`context_loader.py`](./context_loader.py): Fachada única de entrada (`load_api_context`, `load_api_context_from_text`).
