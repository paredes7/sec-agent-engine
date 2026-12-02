# `app/agent/` — Módulo 4: Orquestador IA (Ciclo ReAct) y Memoria de Sesión

## Propósito
Implementa el cerebro cognitivo de **`sec-agent-engine`**. Utiliza un Modelo de Lenguaje (LLM) bajo **Arquitectura Hexagonal (`LLMPort`)** operando con el paradigma **ReAct (*Reasoning + Acting*)** para decidir qué pruebas ejecutar, interpretar observaciones reales y adaptarse mediante memoria de sesión.

---

## Dependencias y Límites
* **Depende de:** `app/models/`, `app/core/` y `app/verifiers/`.
* **Nunca omite los Guardrails:** Toda sonda propuesta por el LLM pasa obligatoriamente por `guardrails.py`.

---

## Organización Modular
* [`exceptions.py`](./exceptions.py): Excepciones del agente (`AgentModuleError`, `AgentLLMError`).
* [`session_memory.py`](./session_memory.py): Base de conocimiento dinámica (`SessionMemory`) para recordar SGBD, WAF y deduplicar hallazgos.
* [`tools/`](./tools/README.md): Subpaquete modular de herramientas (`schemas.py`, `sqli_handlers.py`, `xss_handler.py`, `registry.py`).
* [`prompts.py`](./prompts.py): Plantillas de sistema y constructor de prompts contextuales.
* [`llm/`](./llm/README.md): Subpaquete hexagonal (`port.py`, `json_parser.py`, `gemini_adapter.py`, `ollama_adapter.py`, `heuristic_adapter.py`, `factory.py`).
* [`orchestrator.py`](./orchestrator.py): `SecurityAgentOrchestrator` que ejecuta el ciclo ReAct completo y genera `ScanSummary`.
