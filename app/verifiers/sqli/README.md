# `app/verifiers/sqli/` — Subpaquete Verificador SQL Injection (CWE-89)

## Propósito
Implementa la detección determinista en cascada de inyecciones SQL respetando los Guardrails Éticos y comparando contra `BaselineMetrics`.

---

## Archivos del Subpaquete

| Archivo | Fase | Responsabilidad |
| :--- | :--- | :--- |
| [`_probe_helper.py`](./_probe_helper.py) | Transversal | Valida payloads con `guardrails`, despacha sondas HTTP y genera `curl`. |
| [`error_based.py`](./error_based.py) | Fase 1 | Sondas de ruptura (`string`/`numeric`) + detección Regex de SGBD. |
| [`boolean_differential.py`](./boolean_differential.py) | Fase 2 | Pares `TRUE`/`FALSE` normalizados con doble confirmación de similitud. |
| [`time_based.py`](./time_based.py) | Fase 3 | Retardos condicionales con umbral $\mu + 3\sigma$ y control negativo (`1=2`). |
| [`verifier.py`](./verifier.py) | Orquestador | `SQLInjectionVerifier` que encadena las fases y retorna `VerificationOutcome`. |
