# `app/models/baseline/` — Modelos de Red, Línea Base y WAF (Módulo 2)

## Propósito
Define los esquemas Pydantic que representan respuestas HTTP capturadas, detección de Web Application Firewalls y métricas estadísticas de referencia (*Baseline*) utilizadas por los verificadores del Módulo 3.

---

## Estructura de Archivos

| Archivo | Entidad | Responsabilidad |
| :--- | :--- | :--- |
| [`http_snapshot.py`](./http_snapshot.py) | `HttpResponseSnapshot` | Instantánea de respuesta HTTP (status, latencia en ms, headers en minúsculas, cuerpo). |
| [`waf.py`](./waf.py) | `WafStatus` | Estado de WAF / Rate Limit, proveedor detectado, evidencia y retardo recomendado. |
| [`baseline_metrics.py`](./baseline_metrics.py) | `BaselineMetrics` | Métricas de reposo ($\mu$, $\sigma$, cuerpo normalizado, hash, CSP, `nosniff`, `is_naturally_failing`). |
