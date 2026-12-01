# `app/core/` — Módulo 2: Motor HTTP Asíncrono, Línea Base y WAF

## Propósito
Centraliza toda la comunicación de red con la aplicación objetivo bajo prueba. Se encarga de ejecutar peticiones de forma controlada y asíncrona, establecer el comportamiento normal de referencia (**Línea Base / *Baseline***) y proteger la auditoría frente a bloqueos por cortafuegos (**WAF / *Rate Limiting***).

---

## Responsabilidades
* Gestionar sesiones HTTP/HTTPS asíncronas mediante **`httpx.AsyncClient`** con *connection pooling*, timeouts configurables y control de concurrencia (`asyncio.Semaphore`).
* **Calibración de Línea Base (*Baseline*):** Enviar peticiones legítimas previas por cada endpoint para capturar:
  * Código HTTP esperado.
  * Latencia promedio en reposo ($\Delta t_{\text{base}}$).
  * Longitud del cuerpo y firma estructural de respuesta.
* **Detección de WAF y Ritmo Adaptativo (*Adaptive Throttling*):**
  * Inspeccionar cabeceras de defensa (Cloudflare, ModSecurity, AWS WAF).
  * Aplicar retroceso exponencial con fluctuación aleatoria (*exponential backoff + jitter*) ante respuestas `429 Too Many Requests` o `403 Forbidden`.

---

## Dependencias y Límites
* **Depende de:** `app/models/` (`EndpointDefinition`, `BaselineMetrics`).
* **No interpreta vulnerabilidades:** Solo transporta peticiones, mide métricas y reporta el estado de la red/WAF.

---

## Archivos Previstos
* `http_client.py`: Cliente HTTPX asíncrono resiliente con soporte de reintentos y *throttling*.
* `baseline_collector.py`: Algoritmo de muestreo y cálculo de métricas base.
* `waf_detector.py`: Identificación de firmas WAF y cálculo de retardos recomendados.
