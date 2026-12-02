# `tests/` — Suite de Pruebas Automatizadas

## Propósito
Aloja las pruebas unitarias, pruebas de integración y artefactos de prueba (*fixtures*) organizados de manera espejo respecto a `app/` para garantizar la calidad y el determinismo de cada módulo de **`sec-agent-engine`**.

---

## Estructura Profesional de la Suite

```text
tests/
├── conftest.py                           # Fixtures globales de pytest
├── fixtures/                             # Contratos y artefactos estáticos de prueba
│   ├── sample_openapi.yaml
│   └── sample_endpoints.md
└── unit/                                 # Pruebas unitarias rápidas en memoria
    ├── models/
    │   ├── test_context_models.py        # Modelos del Módulo 1
    │   ├── test_baseline_models.py       # Modelos del Módulo 2
    │   ├── test_finding_models.py        # Modelos del Módulo 3 (Certeza y Hallazgos)
    │   └── test_agent_models.py          # Modelos del Módulo 4 (ReAct y ScanSummary)
    ├── parsers/
    │   ├── test_ref_resolver.py          # Resolución $ref, allOf, RFC 6901 y ciclos
    │   ├── test_dependency_graph.py      # Grafo auth, recursos {id}, Stored XSS y Kahn
    │   ├── test_openapi_parser.py        # Parser OpenAPI YAML/JSON
    │   ├── test_markdown_parser.py       # Parser Markdown y alias de columnas
    │   └── test_context_loader.py        # Fachada única load_api_context
    ├── core/
    │   ├── test_waf_detector.py          # Firmas WAF y backoff ante 429
    │   ├── test_request_builder.py       # Construcción de URL, headers y JSON anidado
    │   ├── test_http_client.py           # Cliente HTTPX asíncrono con MockTransport
    │   ├── test_body_normalizer.py       # Limpieza de ruido dinámico (UUID/fechas/CSRF)
    │   └── test_baseline_collector.py    # Calibración estadística de línea base
    ├── verifiers/
    │   ├── test_guardrails.py            # Guardrails éticos SQLi y XSS
    │   ├── test_curl_builder.py          # Generador curl reproducible
    │   ├── test_sqli_verifier.py         # Error-Based, Boolean Differential y Time-Based
    │   └── test_xss_verifier.py          # Contextos XSS, CSP, JSON FP y Stored XSS
    └── agent/
        ├── test_session_memory.py        # Memoria contextual SGBD, WAF y deduplicación
        ├── test_tools_and_llm.py         # Registro de herramientas, guardrails y adaptadores LLM
        └── test_orchestrator.py          # Ciclo ReAct completo y evasión adaptativa WAF
    └── mcp/
        └── test_mcp_server.py            # Registro de herramientas MCPServer y handlers
    └── api/
        └── test_scans_api.py             # Endpoints FastAPI (/health, /scans, /upload, /cancel)
```

---

## Comandos de Ejecución

Desde la raíz de `sec-agent-engine`:

```powershell
# Ejecutar toda la suite (Módulos 1, 2, 3 y 4)
.\.venv\Scripts\python.exe -m pytest

# Ejecutar solo pruebas del Módulo 4 (agent)
.\.venv\Scripts\python.exe -m pytest tests/unit/agent

# Ejecutar solo pruebas unitarias
.\.venv\Scripts\python.exe -m pytest -m unit
```
