# `app/models/` — Contratos de Datos y Esquemas de Dominio

## Propósito
Define las entidades y modelos de datos canónicos compartidos por todo el sistema utilizando **Pydantic v2**. Funciona como el lenguaje común (contratos tipados) entre los distintos módulos para garantizar integridad referencial, validación automática y serialización limpia hacia JSON.

---

## Capa Arquitectónica
* **Núcleo de Dominio (Hexagonal):** No depende de ningún framework web, cliente HTTP ni proveedor de IA.

---

## Organización Modular

| Elemento | Módulo / Alcance | Descripción |
| :--- | :--- | :--- |
| [`enums.py`](./enums.py) | Transversal | Enumeraciones base (`HttpMethod`, `ParameterLocation`, `AuthType`, `SourceFormat`). |
| [`context/`](./context/README.md) | Módulo 1 | Modelos de contexto de API (`ParameterDefinition`, `AuthDependency`, `DependencyEdge`, `EndpointDefinition`, `ApiContextSpec`). |
| [`baseline/`](./baseline/README.md) | Módulo 2 | Esquemas de instantánea HTTP, detección WAF y métricas de línea base (`HttpResponseSnapshot`, `WafStatus`, `BaselineMetrics`). |
| [`findings/`](./findings/README.md) | Módulo 3 | Modelos de certeza (`ConfidenceScore`), evidencias reproducibles (`VerificationEvidence`) y hallazgos (`VulnerabilityFinding`, `VerificationOutcome`). |
| [`agent/`](./agent/README.md) | Módulo 4 | Modelos de decisión (`AgentDecision`), traza ReAct (`ReActStep`) y resumen consolidado (`ScanSummary`). |
| [`api/`](./api/README.md) | Módulo 5 | DTOs REST (`ScanCreateRequest`, `ScanJobState`, `ScanStatusResponse`, `HealthResponse`). |
