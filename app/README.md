# `app/` — Código Fuente del Motor de Seguridad

## Propósito
Contiene la implementación productiva en **Python** del microservicio `sec-agent-engine`. Está estructurada siguiendo principios de **alta cohesión, bajo acoplamiento y Arquitectura Hexagonal (Puertos y Adaptadores)** para separar la lógica matemática de detección de la infraestructura de red, la API web y el proveedor de IA.

---

## Organización Interna

| Subcarpeta | Módulo / Capa | Responsabilidad Principal |
| :--- | :--- | :--- |
| [`models/`](./models/README.md) | Núcleo de Dominio | Esquemas de datos fuertemente tipados con **Pydantic**. |
| [`parsers/`](./parsers/README.md) | Módulo 1 | Ingesta de contratos OpenAPI/Markdown y grafo de dependencias. |
| [`core/`](./core/README.md) | Módulo 2 | Cliente HTTP asíncrono (`httpx`), *baseline* y detección de WAF. |
| [`verifiers/`](./verifiers/README.md) | Módulo 3 | Algoritmos deterministas para SQLi, XSS (`Playwright`), *guardrails* y *scoring*. |
| [`agent/`](./agent/README.md) | Módulo 4 | Orquestador cognitivo **ReAct**, memoria de sesión y herramientas LLM. |
| [`api/`](./api/README.md) | Módulo 5 | Endpoints REST en **FastAPI**, monitoreo y exportación de reportes. |
| [`mcp/`](./mcp/README.md) | Adaptador MCP | Servidor **Model Context Protocol** que expone herramientas deterministas a clientes IA externos. |
| [`utils/`](./utils/README.md) | Transversal | Diccionarios compartidos y utilidades reutilizables entre módulos. |

---

## Archivos Raíz
* [`main.py`](./main.py): Punto de entrada ASGI (`uvicorn`) que inicializa FastAPI, middlewares CORS, routers y ciclo de vida (`lifespan`).
* [`config.py`](./config.py): Gestión centralizada de variables de entorno, límites de concurrencia, proveedor LLM y parámetros de verificación.
