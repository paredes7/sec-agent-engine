# `document/` — Documentación Técnica y Arquitectura

## Propósito
Aloja toda la documentación técnica, especificaciones de diseño, diagramas de flujo y justificaciones metodológicas que respaldan el desarrollo de **`sec-agent-engine`** tanto a nivel de ingeniería de software como para la defensa del Proyecto de Grado ante la FCyT - UMSS.

---

## Contenido Actual

| Documento | Descripción |
| :--- | :--- |
| [`modulos_sec_agent_engine.md`](./modulos_sec_agent_engine.md) | Especificación detallada de los 5 módulos del motor, pipeline de datos, mejoras profesionales (grafo de estado, WAF, scoring de certeza, memoria de sesión, guardrails éticos) y trazabilidad con los objetivos del perfil. |
| [`guia_estilos_arquitectura_software.md`](./guia_estilos_arquitectura_software.md) | Análisis comparativo de 6 estilos arquitectónicos (Monolito, Modular, Hexagonal, Microservicios Síncronos, EDA y Serverless) y justificación formal de la arquitectura híbrida adoptada. |
| [`anatomia_y_algoritmos_sqli.md`](./anatomia_y_algoritmos_sqli.md) | Explicación profunda de cómo funciona SQL Injection (CWE-89) a nivel interno del motor SQL (Lexer, Parser, AST), su taxonomía completa y el algoritmo paso a paso de detección en `sec-agent-engine` con diagramas BPMN y de secuencia. |
| [`anatomia_y_algoritmos_xss.md`](./anatomia_y_algoritmos_xss.md) | Explicación profunda de cómo funciona Cross-Site Scripting (CWE-79) en el motor del navegador (DOM, V8), los 5 contextos sintácticos, verificación real con Playwright, diagramas BPMN/secuencia y ejemplos prácticos end-to-end. |

---

## Convenciones
* Toda especificación nueva debe redactarse en formato **Markdown (`.md`)** con diagramas en **Mermaid** o **PlantUML** cuando corresponda.
* Mantener sincronizada la documentación ante cualquier cambio estructural en `app/`.
