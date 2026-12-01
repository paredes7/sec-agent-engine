# `sec-agent-engine`

Motor autónomo de pruebas de seguridad en aplicaciones web basado en **OWASP Top 10 (SQLi y XSS)** guiado por contexto mediante Inteligencia Artificial y verificación diferencial determinista.

> **Proyecto de Grado:** Agente autónomo de inteligencia artificial para pruebas de seguridad en aplicaciones web basado en OWASP Top 10 (SQLi y XSS) guiado por contexto  
> **Institución:** Universidad Mayor de San Simón (UMSS) — Facultad de Ciencias y Tecnología — Carrera de Ingeniería de Sistemas  

---

## Propósito del Repositorio

`sec-agent-engine` es el microservicio especializado en **ciberseguridad ofensiva ética e inteligencia artificial** dentro de la arquitectura distribuida del ecosistema `sec-agent`:

* **`sec-agent-backend` (NestJS / TypeScript):** API Gateway, gestión de auditorías, autenticación y WebSockets.
* **`queue-broker` (Redis / BullMQ):** Cola asíncrona de mensajería para desacople y resiliencia de tareas largas.
* **`sec-agent-engine` (Python / FastAPI):** Este repositorio. Ingesta contratos de APIs, calcula líneas base, ejecuta verificadores deterministas y orquesta el ciclo cognitivo ReAct.

---

## Estructura del Proyecto

| Carpeta | Propósito |
| :--- | :--- |
| [`document/`](./document/README.md) | Especificaciones técnicas, trazabilidad académica y guías de arquitectura. |
| [`app/`](./app/README.md) | Código fuente productivo organizado en capas modulares y arquitectura hexagonal. |
| [`tests/`](./tests/README.md) | Suite de pruebas unitarias, de integración y contratos OpenAPI de muestra. |

---

## Documentación Técnica de Referencia

* [Especificación de los 5 Módulos del Prototipo](./document/modulos_sec_agent_engine.md)
* [Guía Comparativa de Estilos Arquitectónicos](./document/guia_estilos_arquitectura_software.md)
