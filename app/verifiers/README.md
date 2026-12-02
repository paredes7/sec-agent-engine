# `app/verifiers/` — Módulo 3: Verificadores Deterministas y Guardrails Éticos

## Propósito
Contiene los algoritmos matemáticos, estructurales y de ejecución en navegador real encargados de **comprobar con certeza científica** si un endpoint es vulnerable a **SQL Injection (CWE-89)** o **Cross-Site Scripting (CWE-79)**, eliminando las conjeturas y los falsos positivos.

---

## Dependencias y Límites
* **Depende de:** `app/core/` (para enviar sondas HTTP y normalizar respuestas), `app/models/` (`EndpointDefinition`, `BaselineMetrics`, `VulnerabilityFinding`, `VerificationOutcome`) y `app/utils/`.
* **No toma decisiones estratégicas globales:** Ejecuta verificaciones puntuales invocadas por el orquestador del Módulo 4.

---

## Organización Modular
* [`exceptions.py`](./exceptions.py): Excepciones del módulo (`VerifierModuleError`, `GuardrailViolationError`).
* [`guardrails.py`](./guardrails.py): Filtro estricto anti-destrucción (`validate_sqli_payload`) y anti-exfiltración (`validate_xss_payload`).
* [`curl_builder.py`](./curl_builder.py): Generador reproducible de comandos `curl` con escape seguro de payloads.
* [`sqli/`](./sqli/README.md): Subpaquete verificador de SQLi (`error_based.py`, `boolean_differential.py`, `time_based.py`, `verifier.py`).
* [`xss/`](./xss/README.md): Subpaquete verificador de XSS (`context_analyzer.py`, `dom_runner.py`, `verifier.py`).
