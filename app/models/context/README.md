# `app/models/context/` — Modelos de Contexto de API (Módulo 1)

## Propósito
Agrupa de forma modular y desacoplada los esquemas Pydantic producidos por los parsers de OpenAPI y Markdown en el **Módulo 1**.

---

## Estructura de Archivos

| Archivo | Entidad | Responsabilidad |
| :--- | :--- | :--- |
| [`parameter.py`](./parameter.py) | `ParameterDefinition` | Parámetros HTTP (`query`, `path`, `header`, `cookie`, `body`), tipos y restricciones. |
| [`auth.py`](./auth.py) | `AuthDependency` | Esquemas de seguridad y flujo de obtención de tokens. |
| [`dependency.py`](./dependency.py) | `DependencyEdge` | Aristas del grafo de estado (`auth_session`, `resource_creation`, `stored_xss_sink`). |
| [`endpoint.py`](./endpoint.py) | `EndpointDefinition` | Operación HTTP normalizada, parámetros y dependencias asociadas. |
| [`api_context.py`](./api_context.py) | `ApiContextSpec` | Contrato raíz completo de la API auditada. |
