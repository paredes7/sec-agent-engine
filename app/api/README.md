# `app/api/` — Módulo 5: Interfaz REST del Microservicio (FastAPI)

## Propósito
Actúa como la capa de exposición y adaptador primario de **`sec-agent-engine`**. Provee los endpoints HTTP asíncronos mediante **FastAPI** para que el orquestador principal (`sec-agent-backend` en NestJS) o clientes autorizados puedan iniciar auditorías, consultar su progreso en tiempo real y obtener los reportes finales estructurados.

---

## Responsabilidades
* Definir las rutas REST versionadas (`/api/v1/scans`, `/health`).
* Validar las solicitudes entrantes mediante esquemas Pydantic y códigos de estado HTTP apropiados (`202 Accepted` para trabajos asíncronos).
* Despachar la ejecución de auditorías en segundo plano (*Background Tasks* o consumo desde cola Redis) sin bloquear el servidor ASGI.
* Serializar los resultados de vulnerabilidades con nivel de certeza, severidad CWE/CVSS, comando `curl` reproducible y guía de remediación.

---

## Dependencias y Límites
* **Depende de:** La fachada/orquestación de los módulos internos (`parsers`, `core`, `verifiers`, `agent`) y `models/`.
* **Regla de Diseño:** Los controladores HTTP deben mantenerse ligeros; no deben contener lógica de negocio ni algoritmos de detección de seguridad.

---

## Archivos Previstos
* `routes_scans.py`: Endpoints para creación, estado, cancelación y obtención de reportes de escaneos.
* `routes_health.py`: Endpoint de verificación de salud del microservicio y disponibilidad de dependencias (LLM, Playwright).
* `dependencies.py`: Inyección de dependencias de FastAPI para sesiones y configuración.
