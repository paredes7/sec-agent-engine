* [ ] 

# `tests/` — Suite de Pruebas Automatizadas

## Propósito

* [ ] 

---

## Estructura Profesional de la Suite

```text
tests/
├── conftest.py                      # Fixtures globales de pytest
├── fixtures/                        # Contratos y artefactos estáticos de prueba
│   ├── sample_openapi.yaml
│   └── sample_endpoints.md
└── unit/                            # Pruebas unitarias rápidas en memoria
    ├── models/
    │   └── test_context_models.py   # Validación y normalización Pydantic
    └── parsers/
        ├── test_ref_resolver.py     # Resolución $ref, allOf, RFC 6901 y ciclos
        ├── test_dependency_graph.py # Grafo auth, recursos {id}, Stored XSS y Kahn
        ├── test_openapi_parser.py   # Parser OpenAPI YAML/JSON
        ├── test_markdown_parser.py  # Parser Markdown y alias de columnas
        └── test_context_loader.py   # Fachada única load_api_context
```

---

## Comandos de Ejecución

Desde la raíz de `sec-agent-engine`:

* [ ] 
  ```powershell
  # Ejecutar toda la suite
  .\.venv\Scripts\python.exe -m pytest

  # Ejecutar solo pruebas unitarias
  .\.venv\Scripts\python.exe -m pytest -m unit

  # Ejecutar pruebas de un subpaquete específico
  .\.venv\Scripts\python.exe -m pytest tests/unit/parsers
  ```
