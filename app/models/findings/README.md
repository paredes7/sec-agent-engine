# `app/models/findings/` — Modelos de Hallazgos y Certeza (Módulo 3)

## Propósito
Define los esquemas Pydantic que modelan la matriz de certeza (*Confidence Scoring*), la evidencia técnica reproducible y los resultados estructurados producidos por los verificadores SQLi y XSS.

---

## Estructura de Archivos

| Archivo | Entidad | Responsabilidad |
| :--- | :--- | :--- |
| [`confidence.py`](./confidence.py) | `ConfidenceLevel`, `ConfidenceScore` | Clasificación cuantitativa ($0\%$–$100\%$) y justificación de certeza. |
| [`finding.py`](./finding.py) | `VulnerabilityFinding`, `VerificationOutcome`, `VerificationEvidence` | Hallazgos CWE-89/CWE-79, severidad CVSS, evidencia reproducible y resultado de verificación. |
