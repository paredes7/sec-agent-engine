# `app/models/` — Contratos de Datos y Esquemas de Dominio

## Propósito
Define las entidades y modelos de datos canónicos compartidos por todo el sistema utilizando **Pydantic v2**. Funciona como el lenguaje común (contratos tipados) entre los distintos módulos para garantizar integridad referencial, validación automática y serialización limpia hacia JSON.

---

## Capa Arquitectónica
* **Núcleo de Dominio (Hexagonal):** No depende de ningún framework web, cliente HTTP ni proveedor de IA.

---

## Responsabilidades
* Validar estrictamente las entradas y salidas entre módulos en tiempo de ejecución.
* Estandarizar la representación de endpoints, parámetros y dependencias de autenticación.
* Definir la estructura de métricas de línea base (*Baseline*) y estado de WAF.
* Modelar los hallazgos de seguridad, niveles de certeza (*Confidence Scoring*), códigos CWE/CVSS y el reporte final.

---

## Archivos Previstos
* `endpoint.py`: `ParameterDefinition`, `AuthDependency`, `EndpointDefinition`.
* `baseline.py`: `BaselineMetrics` (latencia, tamaño, hash estructural, detección WAF).
* `vulnerability.py`: `ConfidenceScore`, `VulnerabilityFinding`, `ScanReport`.
