# `app/core/` — Módulo 2: Motor HTTP Asíncrono, Línea Base y WAF

## Propósito
Centraliza toda la comunicación de red con la aplicación objetivo bajo prueba. Se encarga de ejecutar peticiones de forma controlada y asíncrona, establecer el comportamiento normal de referencia (**Línea Base / *Baseline***) y proteger la auditoría frente a bloqueos por cortafuegos (**WAF / *Rate Limiting***).

---

## Dependencias y Límites
* **Depende de:** `app/models/` (`EndpointDefinition`, `HttpResponseSnapshot`, `WafStatus`, `BaselineMetrics`) y `app/utils/` (`WAF_HEADER_SIGNATURES`, `WAF_BODY_SIGNATURES`).
* **No interpreta vulnerabilidades:** Solo transporta peticiones, mide métricas y reporta el estado de la red/WAF.

---

## Organización Modular
* [`exceptions.py`](./exceptions.py): Excepciones del motor HTTP (`CoreModuleError`, `RequestBuildError`, `HttpTransportError`).
* [`waf_detector.py`](./waf_detector.py): Detección de firmas WAF, rate limits (`429`) y cálculo de *exponential backoff + jitter*.
* [`request_builder.py`](./request_builder.py): Construcción determinista de URL, parámetros y cuerpos JSON/Form desde `EndpointDefinition`.
* [`http_client.py`](./http_client.py): Cliente `httpx.AsyncClient` resiliente con semáforos, medición de latencia y reintentos adaptativos.
* [`body_normalizer.py`](./body_normalizer.py): Limpieza de ruido dinámico (UUIDs, fechas ISO, nonces CSRF) y hash SHA-256 reutilizable.
* [`baseline_collector.py`](./baseline_collector.py): Generador de datos benignos y calibrador estadístico ($\mu$, $\sigma$) de `BaselineMetrics`.
