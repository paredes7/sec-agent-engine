# `app/agent/llm/` — Subpaquete Hexagonal de Proveedores LLM

## Propósito
Aísla al orquestador ReAct de cualquier SDK o API específica de Inteligencia Artificial mediante el puerto `LLMPort`, permitiendo intercambiar Gemini, Ollama local o un planificador heurístico sin tocar la lógica del agente.

---

## Archivos del Subpaquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`port.py`](./port.py) | Interfaz hexagonal `LLMPort`. |
| [`json_parser.py`](./json_parser.py) | Limpieza y validación compartida de salidas JSON hacia `AgentDecision`. |
| [`gemini_adapter.py`](./gemini_adapter.py) | Adaptador oficial Google Gemini (`google-genai` con esquema estructurado). |
| [`ollama_adapter.py`](./ollama_adapter.py) | Adaptador HTTPX para inferencia local con Ollama (`/api/chat`). |
| [`heuristic_adapter.py`](./heuristic_adapter.py) | Planificador determinista de respaldo para ejecución sin API externa. |
| [`factory.py`](./factory.py) | Fábrica `create_llm_adapter(settings)` según la configuración activa. |
