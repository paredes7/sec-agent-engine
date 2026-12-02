# `app/agent/tools/` — Subpaquete de Herramientas del Agente

## Propósito
Fragmenta en módulos pequeños los esquemas JSON y los manejadores que conectan las decisiones del LLM con los verificadores del Módulo 3 y `SessionMemory`.

---

## Archivos del Subpaquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`schemas.py`](./schemas.py) | `TOOL_DEFINITIONS` (JSON Schema) y `ToolExecutionResult`. |
| [`sqli_handlers.py`](./sqli_handlers.py) | Manejadores para `test_sqli_error`, `test_sqli_boolean`, `test_sqli_time` y `send_custom_sqli_probe`. |
| [`xss_handler.py`](./xss_handler.py) | Manejador para `test_xss_contextual` (Reflected y Stored XSS). |
| [`registry.py`](./registry.py) | `SecurityToolRegistry` que enruta llamadas de herramientas y actualiza la memoria de sesión. |
