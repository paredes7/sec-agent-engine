# `tests/` — Suite de Pruebas Automatizadas

## Propósito
Aloja las pruebas unitarias, pruebas de integración y artefactos de muestra (contratos OpenAPI ficticios y respuestas simuladas) para validar la calidad, determinismo y estabilidad de cada módulo de **`sec-agent-engine`** de forma aislada y reproducible.

---

## Estrategia de Pruebas
1. **Pruebas Unitarias Puras (`parsers`, `models`, `guardrails`):**
   * Validación de lectura OpenAPI y construcción de grafo sin dependencias de red.
   * Verificación estricta de que los *guardrails* rechazan payloads destructivos (`DROP`, `DELETE`, etc.).
2. **Pruebas con Mocks HTTP (`core`, `verifiers`):**
   * Simulación de respuestas del servidor con `respx` o `httpx.MockTransport` para validar el cálculo de *Baseline*, detección WAF y algoritmos diferenciales booleanos/temporales.
3. **Pruebas de Integración de Laboratorio:**
   * Validación controlada contra entornos vulnerables de prueba (OWASP Juice Shop / DVWA en Docker).

---

## Archivos Previstos
* `sample_openapi.yaml`: Contrato OpenAPI de prueba para validar el Módulo 1.
* `test_parser.py`: Pruebas unitarias del parser y grafo de dependencias.
* `test_baseline.py`: Pruebas del cliente HTTP, línea base y detección de WAF.
* `test_verifiers.py`: Pruebas de *guardrails*, SQLi diferencial y XSS.
* `test_api.py`: Pruebas de integración sobre los endpoints de FastAPI.
