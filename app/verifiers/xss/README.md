# `app/verifiers/xss/` — Subpaquete Verificador XSS (CWE-79)

## Propósito
Implementa la detección contextual y dinámica de **Reflected XSS** y **Stored XSS** combinando sondeo por canarios, clasificación sintáctica del DOM y ejecución real en Chromium *headless* con Playwright.

---

## Archivos del Subpaquete

| Archivo | Responsabilidad |
| :--- | :--- |
| [`context_analyzer.py`](./context_analyzer.py) | Clasifica dónde se refleja el canario (`html_body`, `html_attr_double/single`, `js_string`, `url_href`, `json_api`, `non_executable_tag`) y valida qué caracteres sobrevivieron. |
| [`dom_runner.py`](./dom_runner.py) | Puerto `DomExecutionPort` y adaptador `PlaywrightDomRunner` para confirmación V8 real y detección de bloqueos CSP. |
| [`verifier.py`](./verifier.py) | Orquestador `CrossSiteScriptingVerifier` para Reflected y Stored XSS (`stored_sink_targets`). |
